use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const ELF_BASE: u64 = 0x400000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;
const ELF_PLT_VA: u64 = ELF_BASE + 0x1100;
const ELF_GOT_VA: u64 = ELF_BASE + 0x2000;
const ELF_RELOC_SLOT_VA: u64 = ELF_BASE + 0x2008;

const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_VA: u64 = PE_BASE + 0x1000;
const PE_IAT_SLOT_VA: u64 = PE_BASE + 0x2040;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_revium"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "command failed: {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn elf_phdr(b: &mut [u8], idx: usize, kind: u32, flags: u32, off: u64, va: u64, sz: u64) {
    let at = 64 + idx * 56;
    put32(b, at, kind);
    put32(b, at + 4, flags);
    put64(b, at + 8, off);
    put64(b, at + 16, va);
    put64(b, at + 32, sz);
    put64(b, at + 40, sz);
    put64(b, at + 48, 0x1000);
}

#[allow(clippy::too_many_arguments)]
fn elf_shdr(
    b: &mut [u8],
    shoff: usize,
    idx: usize,
    name: u32,
    ty: u32,
    flags: u64,
    va: u64,
    off: u64,
    sz: u64,
    link: u32,
    info: u32,
    ent: u64,
) {
    let at = shoff + idx * 64;
    put32(b, at, name);
    put32(b, at + 4, ty);
    put64(b, at + 8, flags);
    put64(b, at + 16, va);
    put64(b, at + 24, off);
    put64(b, at + 32, sz);
    put32(b, at + 40, link);
    put32(b, at + 44, info);
    put64(b, at + 48, 8);
    put64(b, at + 56, ent);
}

fn write_build_id_note(buf: &mut [u8], build_id: &[u8]) -> usize {
    let desc_padded = (build_id.len() + 3) & !3;
    put32(buf, 0, 4); // namesz = "GNU\0"
    put32(buf, 4, build_id.len() as u32);
    put32(buf, 8, 3); // NT_GNU_BUILD_ID
    buf[12..16].copy_from_slice(b"GNU\0");
    buf[16..16 + build_id.len()].copy_from_slice(build_id);
    16 + desc_padded
}

/// Deterministic ELF64 with `.dynsym`, `.dynstr`, `.rela.plt` (`puts`), `.plt.sec`,
/// `.rela.dyn` (`R_X86_64_RELATIVE`), `.dynamic` (`DT_NEEDED libc.so.6`), optional Build-ID note,
/// and code containing a PLT call, a data ref to the relocated slot, and an unresolved `call rax`.
fn build_elf64(build_id: Option<&[u8]>, entry_sym: &str) -> Vec<u8> {
    let shoff = 0x2600usize;
    let n_ph = if build_id.is_some() { 3usize } else { 2 };
    let n_sh = if build_id.is_some() { 10usize } else { 9 };
    let mut b = vec![0u8; shoff + n_sh * 64];

    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, n_ph as u16);
    put16(&mut b, 58, 64);
    put16(&mut b, 60, n_sh as u16);
    put16(&mut b, 62, 8); // .shstrtab

    elf_phdr(&mut b, 0, 1, 5, 0x1000, ELF_TEXT_VA, 0x200);
    elf_phdr(&mut b, 1, 1, 6, 0x2000, ELF_GOT_VA, 0x500);

    // .text: call plt; lea rax, [rip -> reloc_slot]; call rax; ret
    let rel_plt = i32::try_from(ELF_PLT_VA as i64 - (ELF_TEXT_VA + 5) as i64).unwrap();
    b[0x1000] = 0xe8;
    b[0x1001..0x1005].copy_from_slice(&rel_plt.to_le_bytes());
    b[0x1005..0x1008].copy_from_slice(&[0x48, 0x8d, 0x05]);
    let rel_slot = i32::try_from(ELF_RELOC_SLOT_VA as i64 - (ELF_TEXT_VA + 12) as i64).unwrap();
    b[0x1008..0x100c].copy_from_slice(&rel_slot.to_le_bytes());
    b[0x100c..0x100f].copy_from_slice(&[0xff, 0xd0, 0xc3]);

    // .plt.sec: endbr64; jmp [rip -> got_va]
    b[0x1100..0x1106].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
    let disp = i32::try_from(ELF_GOT_VA as i64 - (ELF_PLT_VA + 10) as i64).unwrap();
    b[0x1106..0x110a].copy_from_slice(&disp.to_le_bytes());

    // .dynstr at 0x2200
    let mut dynstr = Vec::from(&b"\0puts\0libc.so.6\0"[..]);
    let entry_off = dynstr.len() as u32;
    dynstr.extend_from_slice(entry_sym.as_bytes());
    dynstr.push(0);
    b[0x2200..0x2200 + dynstr.len()].copy_from_slice(&dynstr);

    // .dynsym at 0x2100: [0]=UNDEF, [1]=puts, [2]=entry_sym
    put32(&mut b, 0x2100 + 24, 1);
    b[0x2100 + 24 + 4] = 0x12;
    put32(&mut b, 0x2100 + 48, entry_off);
    b[0x2100 + 48 + 4] = 0x12;
    put16(&mut b, 0x2100 + 48 + 6, 1); // .text
    put64(&mut b, 0x2100 + 48 + 8, ELF_TEXT_VA);
    put64(&mut b, 0x2100 + 48 + 16, 15);

    // .rela.plt at 0x2300: R_X86_64_JUMP_SLOT (7) -> puts
    put64(&mut b, 0x2300, ELF_GOT_VA);
    put64(&mut b, 0x2300 + 8, (1u64 << 32) | 7);

    // .rela.dyn at 0x2340: R_X86_64_RELATIVE (8) at ELF_RELOC_SLOT_VA
    put64(&mut b, 0x2340, ELF_RELOC_SLOT_VA);
    put64(&mut b, 0x2340 + 8, 8);
    put64(&mut b, 0x2340 + 16, ELF_TEXT_VA);

    // .dynamic at 0x2380: DT_NEEDED (1) -> libc.so.6 (offset 6), DT_NULL (0)
    put64(&mut b, 0x2380, 1);
    put64(&mut b, 0x2388, 6);

    // .shstrtab at 0x2480
    let shstr = b"\0.text\0.plt.sec\0.dynsym\0.dynstr\0.rela.plt\0.rela.dyn\0.dynamic\0.shstrtab\0.note.gnu.build-id\0";
    b[0x2480..0x2480 + shstr.len()].copy_from_slice(shstr);

    elf_shdr(
        &mut b,
        shoff,
        1,
        1,
        1,
        6,
        ELF_TEXT_VA,
        0x1000,
        0x20,
        0,
        0,
        0,
    );
    elf_shdr(
        &mut b, shoff, 2, 7, 1, 6, ELF_PLT_VA, 0x1100, 0x10, 0, 0, 16,
    );
    elf_shdr(
        &mut b,
        shoff,
        3,
        16,
        11,
        2,
        ELF_BASE + 0x2100,
        0x2100,
        72,
        4,
        1,
        24,
    );
    elf_shdr(
        &mut b,
        shoff,
        4,
        24,
        3,
        2,
        ELF_BASE + 0x2200,
        0x2200,
        dynstr.len() as u64,
        0,
        0,
        0,
    );
    elf_shdr(
        &mut b,
        shoff,
        5,
        32,
        4,
        2,
        ELF_BASE + 0x2300,
        0x2300,
        24,
        3,
        0,
        24,
    );
    elf_shdr(
        &mut b,
        shoff,
        6,
        42,
        4,
        2,
        ELF_BASE + 0x2340,
        0x2340,
        24,
        3,
        0,
        24,
    );
    elf_shdr(
        &mut b,
        shoff,
        7,
        52,
        6,
        3,
        ELF_BASE + 0x2380,
        0x2380,
        32,
        4,
        0,
        16,
    );
    elf_shdr(
        &mut b,
        shoff,
        8,
        61,
        3,
        0,
        ELF_BASE + 0x2480,
        0x2480,
        shstr.len() as u64,
        0,
        0,
        0,
    );

    if let Some(id) = build_id {
        let note_len = write_build_id_note(&mut b[0x2400..], id);
        elf_phdr(&mut b, 2, 4, 4, 0x2400, ELF_BASE + 0x2400, note_len as u64);
        elf_shdr(
            &mut b,
            shoff,
            9,
            71,
            7,
            2,
            ELF_BASE + 0x2400,
            0x2400,
            note_len as u64,
            0,
            0,
            0,
        );
    }
    b
}

/// Detached ELF64 debug twin carrying a GNU Build-ID note and `.symtab` definition at `ELF_TEXT_VA`.
fn build_elf_debug_twin(build_id: &[u8], sym_name: &str) -> Vec<u8> {
    let shoff = 0x1000usize;
    let mut b = vec![0u8; shoff + 5 * 64];

    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 58, 64);
    put16(&mut b, 60, 5);
    put16(&mut b, 62, 4); // .shstrtab

    let note_len = write_build_id_note(&mut b[0x200..], build_id);

    let mut strtab = vec![0u8];
    strtab.extend_from_slice(sym_name.as_bytes());
    strtab.push(0);
    b[0x300..0x300 + strtab.len()].copy_from_slice(&strtab);

    // .symtab at 0x400: [0]=UNDEF, [1]=sym_name at ELF_TEXT_VA
    put32(&mut b, 0x400 + 24, 1);
    b[0x400 + 24 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    put16(&mut b, 0x400 + 24 + 6, 1);
    put64(&mut b, 0x400 + 24 + 8, ELF_TEXT_VA);
    put64(&mut b, 0x400 + 24 + 16, 15);

    let shstr = b"\0.note.gnu.build-id\0.symtab\0.strtab\0.shstrtab\0";
    b[0x500..0x500 + shstr.len()].copy_from_slice(shstr);

    elf_shdr(
        &mut b,
        shoff,
        1,
        1,
        7,
        2,
        0,
        0x200,
        note_len as u64,
        0,
        0,
        0,
    );
    elf_shdr(&mut b, shoff, 2, 20, 2, 0, 0, 0x400, 48, 3, 1, 24);
    elf_shdr(
        &mut b,
        shoff,
        3,
        28,
        3,
        0,
        0,
        0x300,
        strtab.len() as u64,
        0,
        0,
        0,
    );
    elf_shdr(
        &mut b,
        shoff,
        4,
        36,
        3,
        0,
        0,
        0x500,
        shstr.len() as u64,
        0,
        0,
        0,
    );
    b
}

/// Minimal PE32+ with export `pe_entry_export`, IAT import `kernel32.dll!ExitProcess`,
/// base relocation `IMAGE_REL_BASED_DIR64`, and CodeView RSDS record.
fn build_pe32_plus_with_codeview(guid_raw: [u8; 16], age: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0xe00];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80); // e_lfanew
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    // FileHeader at 0x84 (20 bytes)
    put16(&mut b, 0x84, 0x8664); // AMD64
    put16(&mut b, 0x86, 3); // NumberOfSections
    put16(&mut b, 0x94, 0xf0); // SizeOfOptionalHeader
    put16(&mut b, 0x96, 0x22); // Characteristics

    // OptionalHeader64 at 0x98
    let opt = 0x98;
    put16(&mut b, opt, 0x020b); // PE32+
    put32(&mut b, opt + 16, 0x1000); // AddressOfEntryPoint
    put64(&mut b, opt + 24, PE_BASE);
    put32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put32(&mut b, opt + 36, 0x200); // FileAlignment
    put32(&mut b, opt + 56, 0x4000); // SizeOfImage
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put32(&mut b, opt + 108, 16); // NumberOfRvaAndSizes

    let dd = opt + 112;
    // Export (0): RVA 0x2100, size 0x80
    put32(&mut b, dd, 0x2100);
    put32(&mut b, dd + 4, 0x80);
    // Import (1): RVA 0x2000, size 40
    put32(&mut b, dd + 8, 0x2000);
    put32(&mut b, dd + 12, 40);
    // BaseReloc (5): RVA 0x3000, size 12
    put32(&mut b, dd + 5 * 8, 0x3000);
    put32(&mut b, dd + 5 * 8 + 4, 12);
    // Debug (6): RVA 0x2200, size 28
    put32(&mut b, dd + 6 * 8, 0x2200);
    put32(&mut b, dd + 6 * 8 + 4, 28);

    // Section headers at 0x188
    let sec = |b: &mut [u8],
               i: usize,
               name: &[u8],
               vsize: u32,
               rva: u32,
               raw_sz: u32,
               raw_off: u32,
               ch: u32| {
        let at = 0x188 + i * 40;
        b[at..at + name.len()].copy_from_slice(name);
        put32(b, at + 8, vsize);
        put32(b, at + 12, rva);
        put32(b, at + 16, raw_sz);
        put32(b, at + 20, raw_off);
        put32(b, at + 36, ch);
    };
    sec(
        &mut b,
        0,
        b".text",
        0x400,
        0x1000,
        0x400,
        0x200,
        0x6000_0020,
    );
    sec(
        &mut b,
        1,
        b".rdata",
        0x600,
        0x2000,
        0x600,
        0x600,
        0x4000_0040,
    );
    sec(
        &mut b,
        2,
        b".reloc",
        0x200,
        0x3000,
        0x200,
        0xc00,
        0x4200_0040,
    );

    // .text at 0x200 (VA 0x140001000): call [rip -> 0x140002040]; ret
    b[0x200..0x202].copy_from_slice(&[0xff, 0x15]);
    let disp = i32::try_from(PE_IAT_SLOT_VA as i64 - (PE_TEXT_VA + 6) as i64).unwrap();
    b[0x202..0x206].copy_from_slice(&disp.to_le_bytes());
    b[0x206] = 0xc3;

    // .rdata at 0x600 (RVA 0x2000): Import descriptor
    put32(&mut b, 0x600, 0x2030); // ILT RVA
    put32(&mut b, 0x600 + 12, 0x2070); // DLL name RVA
    put32(&mut b, 0x600 + 16, 0x2040); // IAT RVA
    put64(&mut b, 0x630, 0x2050); // ILT[0] -> IMAGE_IMPORT_BY_NAME
    put64(&mut b, 0x640, 0x2050); // IAT[0]
    b[0x652..0x65e].copy_from_slice(b"ExitProcess\0");
    b[0x670..0x67d].copy_from_slice(b"kernel32.dll\0");

    // Export directory at 0x700 (RVA 0x2100)
    put32(&mut b, 0x700 + 12, 0x2140); // Name RVA
    put32(&mut b, 0x700 + 16, 1); // Base
    put32(&mut b, 0x700 + 20, 1); // NumberOfFunctions
    put32(&mut b, 0x700 + 24, 1); // NumberOfNames
    put32(&mut b, 0x700 + 28, 0x2128); // AddressOfFunctions
    put32(&mut b, 0x700 + 32, 0x212c); // AddressOfNames
    put32(&mut b, 0x700 + 36, 0x2130); // AddressOfNameOrdinals
    put32(&mut b, 0x728, 0x1000); // func[0] -> .text
    put32(&mut b, 0x72c, 0x2150); // name[0]
    put16(&mut b, 0x730, 0); // ord[0]
    b[0x740..0x74b].copy_from_slice(b"sample.dll\0");
    b[0x750..0x760].copy_from_slice(b"pe_entry_export\0");

    // Debug directory at 0x800 (RVA 0x2200): CodeView RSDS at RVA 0x2220
    put32(&mut b, 0x800 + 12, 2); // IMAGE_DEBUG_TYPE_CODEVIEW
    let cv_path = b"C:\\build\\sample.pdb\0";
    put32(&mut b, 0x800 + 16, (24 + cv_path.len()) as u32);
    put32(&mut b, 0x800 + 20, 0x2220); // AddressOfRawData
    put32(&mut b, 0x800 + 24, 0x820); // PointerToRawData
    b[0x820..0x824].copy_from_slice(b"RSDS");
    b[0x824..0x834].copy_from_slice(&guid_raw);
    put32(&mut b, 0x834, age);
    b[0x838..0x838 + cv_path.len()].copy_from_slice(cv_path);

    // .reloc at 0xc00 (RVA 0x3000): DIR64 at 0x1010 + padding ABSOLUTE
    put32(&mut b, 0xc00, 0x1000);
    put32(&mut b, 0xc04, 12);
    put16(&mut b, 0xc08, (10u16 << 12) | 0x10);
    put16(&mut b, 0xc0a, 0);
    b
}

/// Minimal valid MSF v7.00 PDB with PDB Info (GUID/Age), DBI, and one `S_PUB32` at seg 1 off 0.
fn build_msf7_pdb(guid_raw: [u8; 16], age: u32, pub_sym: &str) -> Vec<u8> {
    const BS: usize = 512;
    const NB: usize = 8;
    let mut b = vec![0u8; BS * NB];

    // Stream 4: symbol record stream (S_PUB32 = 0x110e)
    let mut name_cstr = pub_sym.as_bytes().to_vec();
    name_cstr.push(0);
    let rec_len = 2 + 4 + 4 + 2 + name_cstr.len(); // typ + flags + off + seg + name
    let sym_len = 2 + rec_len;
    let sym_blk = &mut b[6 * BS..7 * BS];
    put16(sym_blk, 0, rec_len as u16);
    put16(sym_blk, 2, 0x110e);
    put32(sym_blk, 4, 0); // flags
    put32(sym_blk, 8, 0); // offset = 0 in .text
    put16(sym_blk, 12, 1); // segment = 1 (.text)
    sym_blk[14..14 + name_cstr.len()].copy_from_slice(&name_cstr);

    // Stream 1: PDB Info Stream (block 4, 28 bytes)
    let pdbi = &mut b[4 * BS..5 * BS];
    put32(pdbi, 0, 2000_0404);
    put32(pdbi, 4, 1);
    put32(pdbi, 8, age);
    pdbi[12..28].copy_from_slice(&guid_raw);

    // Stream 3: DBI Stream (block 5, 64 bytes, SymRecordStream = 4 at offset 20)
    let dbi = &mut b[5 * BS..6 * BS];
    put16(dbi, 20, 4);

    // Stream directory (block 3): 5 streams
    let mut dir = Vec::new();
    dir.extend_from_slice(&5u32.to_le_bytes());
    for sz in [u32::MAX, 28u32, u32::MAX, 64u32, sym_len as u32] {
        dir.extend_from_slice(&sz.to_le_bytes());
    }
    for blk in [4u32, 5u32, 6u32] {
        dir.extend_from_slice(&blk.to_le_bytes());
    }
    b[3 * BS..3 * BS + dir.len()].copy_from_slice(&dir);

    // Block map (block 2): directory lives in block 3
    put32(&mut b, 2 * BS, 3);

    // Superblock (block 0)
    b[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
    put32(&mut b, 32, BS as u32);
    put32(&mut b, 36, 1);
    put32(&mut b, 40, NB as u32);
    put32(&mut b, 44, dir.len() as u32);
    put32(&mut b, 48, 0);
    put32(&mut b, 52, 2); // block map block
    b
}

#[test]
fn cli_xrefs_elf_imports_relocs_and_bidirectional_query() {
    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("sample.elf");
    fs::write(&elf_path, build_elf64(None, "entry_sym")).unwrap();

    let bundle: Value = serde_json::from_str(&ok(&[arg(&elf_path), "xrefs", "--json"])).unwrap();
    assert_eq!(bundle["symbols"]["format"], "ELF64");
    assert_eq!(
        bundle["symbols"]["needed_libraries"],
        serde_json::json!(["libc.so.6"])
    );
    assert!(
        bundle["symbols"]["imports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| {
                i["name"] == "puts" && i["slot_va"] == ELF_GOT_VA && i["thunk_va"] == ELF_PLT_VA
            })
    );
    assert!(
        bundle["symbols"]["relocations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| { r["va"] == ELF_RELOC_SLOT_VA && r["kind"] == "R_X86_64_RELATIVE" })
    );
    assert!(bundle["xrefs"]["resolved_imports"].as_u64().unwrap() >= 1);
    assert!(bundle["xrefs"]["resolved_relocs"].as_u64().unwrap() >= 1);
    assert!(bundle["xrefs"]["unresolved_count"].as_u64().unwrap() >= 1);
    assert!(
        bundle["xrefs"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| { e["kind"] == "unresolved" && e["from"] == ELF_TEXT_VA + 12 })
    );

    // Bidirectional query targeting GOT slot returns incoming import_call edge.
    let slot_hex = format!("{ELF_GOT_VA:#x}");
    let queried: Value =
        serde_json::from_str(&ok(&[arg(&elf_path), "xrefs", "--va", &slot_hex, "--json"])).unwrap();
    assert!(
        queried["xrefs"]["incoming"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| {
                e["from"] == ELF_TEXT_VA
                    && e["kind"] == "import_call"
                    && e["target_name"] == "puts"
                    && e["writable_slot"] == true
            })
    );

    // Bidirectional query targeting `call rax` site returns outgoing unresolved edge.
    let ind_hex = format!("{:#x}", ELF_TEXT_VA + 12);
    let queried_ind: Value =
        serde_json::from_str(&ok(&[arg(&elf_path), "xrefs", "--va", &ind_hex, "--json"])).unwrap();
    assert!(
        queried_ind["xrefs"]["outgoing"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| { e["kind"] == "unresolved" && e["unresolved"] == true })
    );
}

#[test]
fn cli_xrefs_debug_twin_build_id_match_mismatch_and_conflict() {
    let bid_ok = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let bid_bad = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01];
    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("main.elf");
    let dbg_match = dir.path().join("main.debug");
    let dbg_mismatch = dir.path().join("wrong.debug");

    fs::write(&elf_path, build_elf64(Some(&bid_ok), "entry_sym")).unwrap();
    fs::write(&dbg_match, build_elf_debug_twin(&bid_ok, "debug_alias")).unwrap();
    fs::write(&dbg_mismatch, build_elf_debug_twin(&bid_bad, "wrong_alias")).unwrap();

    let matched: Value = serde_json::from_str(&ok(&[
        arg(&elf_path),
        "xrefs",
        "--debug",
        arg(&dbg_match),
        "--json",
    ]))
    .unwrap();
    assert_eq!(matched["symbols"]["debug_status"], "matched_build_id");
    assert!(
        matched["symbols"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| {
                c["va"] == ELF_TEXT_VA
                    && c["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"] == "debug_alias")
                    && c["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"] == "entry_sym")
            })
    );

    let rejected: Value = serde_json::from_str(&ok(&[
        arg(&elf_path),
        "xrefs",
        "--debug",
        arg(&dbg_mismatch),
        "--json",
    ]))
    .unwrap();
    assert_eq!(rejected["symbols"]["debug_status"], "rejected_mismatch");
    assert!(
        !rejected["symbols"]["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["source"] == "elf_debug_symtab")
    );
}

#[test]
fn cli_xrefs_pe_imports_relocs_and_pdb_guid_age_verification() {
    let guid_ok = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let guid_bad = [9u8; 16];
    let dir = tempfile::tempdir().unwrap();
    let pe_path = dir.path().join("sample.dll");
    let pdb_ok = dir.path().join("ok.pdb");
    let pdb_bad_guid = dir.path().join("bad_guid.pdb");
    let pdb_bad_age = dir.path().join("bad_age.pdb");

    fs::write(&pe_path, build_pe32_plus_with_codeview(guid_ok, 3)).unwrap();
    fs::write(&pdb_ok, build_msf7_pdb(guid_ok, 3, "pdb_entry_pub")).unwrap();
    fs::write(&pdb_bad_guid, build_msf7_pdb(guid_bad, 3, "bad_pub")).unwrap();
    fs::write(&pdb_bad_age, build_msf7_pdb(guid_ok, 4, "bad_age_pub")).unwrap();

    let matched: Value = serde_json::from_str(&ok(&[
        arg(&pe_path),
        "xrefs",
        "--debug",
        arg(&pdb_ok),
        "--json",
    ]))
    .unwrap();
    assert_eq!(matched["symbols"]["format"], "PE32+");
    assert_eq!(matched["symbols"]["debug_status"], "matched_pdb_guid_age");
    assert_eq!(matched["symbols"]["debug_identity"]["pe_pdb_age"], 3);
    assert!(
        matched["symbols"]["imports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| {
                i["library"] == "kernel32.dll"
                    && i["name"] == "ExitProcess"
                    && i["slot_va"] == PE_IAT_SLOT_VA
            })
    );
    assert!(
        matched["symbols"]["relocations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| { r["va"] == PE_TEXT_VA + 0x10 && r["kind"] == "IMAGE_REL_BASED_DIR64" })
    );
    assert!(
        matched["symbols"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| {
                c["va"] == PE_TEXT_VA
                    && c["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"] == "pe_entry_export" && n["source"] == "pe_export")
                    && c["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"] == "pdb_entry_pub" && n["source"] == "pdb_public")
            })
    );

    for bad in [&pdb_bad_guid, &pdb_bad_age] {
        let rej: Value = serde_json::from_str(&ok(&[
            arg(&pe_path),
            "xrefs",
            "--debug",
            arg(bad),
            "--json",
        ]))
        .unwrap();
        assert_eq!(rej["symbols"]["debug_status"], "rejected_mismatch");
        assert!(
            !rej["symbols"]["symbols"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["source"] == "pdb_public")
        );
    }
}

#[cfg(feature = "extensions")]
#[test]
fn project_inspect_xrefs_analyst_conflict_and_mcp_prepare_symbols() {
    use revium_view::digest;
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("sample.elf");
    let db_path = dir.path().join("project.revium");
    let default_before = dir.path().join("default_before.view");
    let default_after = dir.path().join("default_after.view");
    let sym_view = dir.path().join("symbols.view");

    let bid = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    fs::write(&elf_path, build_elf64(Some(&bid), "entry_sym")).unwrap();
    let import_out = ok(&[arg(&elf_path), "import", arg(&db_path)]);
    let snap = import_out.split_whitespace().last().unwrap().to_owned();

    // Add an analyst rename creating a preserved conflict with entry_sym.
    let va_hex = format!("{ELF_TEXT_VA:#x}");
    ok(&[
        arg(&db_path),
        "edit",
        &snap,
        "0",
        &va_hex,
        "rename",
        "analyst_custom_name",
    ]);

    let inspected: Value =
        serde_json::from_str(&ok(&[arg(&db_path), "inspect", "xrefs", "--json"])).unwrap();
    assert!(
        inspected["symbols"]["conflicts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| {
                c["va"] == ELF_TEXT_VA
                    && c["names"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"] == "entry_sym" && n["source"] == "elf_dynsym")
                    && c["names"].as_array().unwrap().iter().any(|n| {
                        n["name"] == "analyst_custom_name" && n["source"] == "analyst_label"
                    })
            })
    );

    // Default prepare digest stays unchanged by --symbols projections.
    ok(&[arg(&db_path), "prepare", arg(&default_before)]);
    let before_digest = digest(&fs::read(&default_before).unwrap());

    ok(&[arg(&db_path), "prepare", arg(&sym_view), "--symbols"]);
    let sym_grant = digest(&fs::read(&sym_view).unwrap());
    assert_ne!(sym_grant, before_digest);

    ok(&[arg(&db_path), "prepare", arg(&default_after)]);
    assert_eq!(digest(&fs::read(&default_after).unwrap()), before_digest);

    let preview = ok(&[arg(&sym_view), "preview"]);
    assert!(preview.contains(&format!("SHA-256 {sym_grant}")));

    // Live stdio MCP JSON-RPC verification.
    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&sym_view), "mcp", "--grant", &sym_grant])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |msg: Value, stdin: &mut std::process::ChildStdin| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "symbols-r4182-test", "version": "1"}
            }
        }),
        &mut stdin,
    );
    assert_eq!(init["id"], 1);
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let desc = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "describe_view", "arguments": {}}
        }),
        &mut stdin,
    );
    assert_ne!(desc["result"]["isError"], true);
    let mcp_snap = desc["result"]["structuredContent"]["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut import_id = None;
    for (req_id, kind) in [(3, "import"), (4, "symbol_conflict"), (5, "xref")] {
        let resp = rpc(
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "list_entities",
                    "arguments": {"view": sym_grant, "snapshot": mcp_snap, "kind": kind, "limit": 50}
                }
            }),
            &mut stdin,
        );
        assert_ne!(resp["result"]["isError"], true);
        let recs = resp["result"]["structuredContent"]["records"]
            .as_array()
            .unwrap();
        assert!(!recs.is_empty(), "expected non-empty MCP kind={kind}");
        if kind == "import" {
            import_id = Some(recs[0]["id"].as_str().unwrap().to_owned());
        }
    }

    let summary_id = format!("symbols:summary:{ELF_TEXT_VA:x}");
    let summary_ev = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": sym_grant, "snapshot": mcp_snap, "fact": summary_id}
            }
        }),
        &mut stdin,
    );
    assert_ne!(summary_ev["result"]["isError"], true);
    let summary_text = summary_ev["result"]["structuredContent"]["records"][0]["text"]
        .as_str()
        .unwrap();
    assert!(summary_text.contains("imports=1"));
    assert!(summary_text.contains("conflicts="));

    let imp_id = import_id.unwrap();
    let imp_ev = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": sym_grant, "snapshot": mcp_snap, "fact": imp_id}
            }
        }),
        &mut stdin,
    );
    assert_ne!(imp_ev["result"]["isError"], true);
    assert_eq!(
        imp_ev["result"]["structuredContent"]["records"][0]["id"],
        imp_id
    );

    drop(stdin);
    assert!(child.wait().unwrap().success());
}
