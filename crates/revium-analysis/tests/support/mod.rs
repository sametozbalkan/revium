//! Passive fixtures generated without the reader under test. No startup code.

#[allow(dead_code)]
pub mod preview;

fn put16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}
fn put32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
fn put64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// A0 has two named objects and a zero-filled tail.
pub fn specimen() -> Vec<u8> {
    const STRTAB: &[u8] = b"\0player::draw\0ui::draw\0";
    const SHSTRTAB: &[u8] = b"\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    const RODATA_OFF: usize = 0x100;
    const STRTAB_OFF: usize = RODATA_OFF + 16;
    const SYMTAB_OFF: usize = (STRTAB_OFF + STRTAB.len() + 7) & !7;
    const SHSTRTAB_OFF: usize = SYMTAB_OFF + 72;
    const SHOFF: usize = (SHSTRTAB_OFF + SHSTRTAB.len() + 7) & !7;

    let mut buf = vec![0u8; SHOFF + 5 * 64];

    buf[0] = 0x7f;
    buf[1..4].copy_from_slice(b"ELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    put16(&mut buf, 16, 2);
    put16(&mut buf, 18, 0x3e);
    put32(&mut buf, 20, 1);
    put64(&mut buf, 32, 64);
    put64(&mut buf, 40, SHOFF as u64);
    put16(&mut buf, 52, 64);
    put16(&mut buf, 54, 56);
    put16(&mut buf, 56, 1);
    put16(&mut buf, 58, 64);
    put16(&mut buf, 60, 5);
    put16(&mut buf, 62, 4);

    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 4);
    put64(&mut buf, 72, RODATA_OFF as u64);
    put64(&mut buf, 80, 0x400100);
    put64(&mut buf, 88, 0x400100);
    put64(&mut buf, 96, 16);
    put64(&mut buf, 104, 32);
    put64(&mut buf, 112, 0x100);

    buf[RODATA_OFF..RODATA_OFF + 8].copy_from_slice(b"Preview\0");
    put32(&mut buf, RODATA_OFF + 8, 40);
    buf[STRTAB_OFF..STRTAB_OFF + STRTAB.len()].copy_from_slice(STRTAB);
    buf[SHSTRTAB_OFF..SHSTRTAB_OFF + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);

    put32(&mut buf, SYMTAB_OFF + 24, 1);
    buf[SYMTAB_OFF + 28] = 0x11;
    put16(&mut buf, SYMTAB_OFF + 30, 1);
    put64(&mut buf, SYMTAB_OFF + 32, 0x400100);
    put64(&mut buf, SYMTAB_OFF + 40, 8);
    put32(&mut buf, SYMTAB_OFF + 48, 14);
    buf[SYMTAB_OFF + 52] = 0x11;
    put16(&mut buf, SYMTAB_OFF + 54, 1);
    put64(&mut buf, SYMTAB_OFF + 56, 0x400108);
    put64(&mut buf, SYMTAB_OFF + 64, 8);

    type Section = (u32, u32, u64, u64, usize, usize, u32, u32, u64, u64);
    let sections: [Section; 4] = [
        (1, 1, 2, 0x400100, RODATA_OFF, 16, 0, 0, 8, 0),
        (9, 2, 0, 0, SYMTAB_OFF, 72, 3, 1, 8, 24),
        (17, 3, 0, 0, STRTAB_OFF, STRTAB.len(), 0, 0, 1, 0),
        (25, 3, 0, 0, SHSTRTAB_OFF, SHSTRTAB.len(), 0, 0, 1, 0),
    ];
    for (i, section) in sections.iter().enumerate() {
        let base = SHOFF + (i + 1) * 64;
        put32(&mut buf, base, section.0);
        put32(&mut buf, base + 4, section.1);
        put64(&mut buf, base + 8, section.2);
        put64(&mut buf, base + 16, section.3);
        put64(&mut buf, base + 24, section.4 as u64);
        put64(&mut buf, base + 32, section.5 as u64);
        put32(&mut buf, base + 40, section.6);
        put32(&mut buf, base + 44, section.7);
        put64(&mut buf, base + 48, section.8);
        put64(&mut buf, base + 56, section.9);
    }
    buf
}

/// A1 is an ET_DYN specimen containing one unnamed addition routine and no
/// symbol table. Retain .text so a second tool can verify the exact listing.
pub fn stripped_specimen() -> Vec<u8> {
    const VA: u64 = 0x2000;
    const TEXT: usize = 0x100;
    const CODE: &[u8] = &[0x89, 0xf8, 0x01, 0xf0, 0xc3];
    const NAMES: usize = TEXT + CODE.len();
    const STRINGS: &[u8] = b"\0.text\0.shstrtab\0";
    const TABLE: usize = (NAMES + STRINGS.len()).next_multiple_of(8);
    let mut buf = vec![0; TABLE + 3 * 64];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut buf, 16, 3);
    put16(&mut buf, 18, 0x3e);
    put32(&mut buf, 20, 1);
    put64(&mut buf, 32, 64);
    put64(&mut buf, 40, TABLE as u64);
    put16(&mut buf, 52, 64);
    put16(&mut buf, 54, 56);
    put16(&mut buf, 56, 1);
    put16(&mut buf, 58, 64);
    put16(&mut buf, 60, 3);
    put16(&mut buf, 62, 2);

    // One read/execute load range ending before the string table.
    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 5);
    put64(&mut buf, 72, TEXT as u64);
    put64(&mut buf, 80, VA);
    put64(&mut buf, 88, VA);
    put64(&mut buf, 96, CODE.len() as u64);
    put64(&mut buf, 104, CODE.len() as u64);
    put64(&mut buf, 112, 0x100);
    buf[TEXT..NAMES].copy_from_slice(CODE);
    buf[NAMES..NAMES + STRINGS.len()].copy_from_slice(STRINGS);

    let text = TABLE + 64;
    put32(&mut buf, text, 1);
    put32(&mut buf, text + 4, 1);
    put64(&mut buf, text + 8, 6);
    put64(&mut buf, text + 16, VA);
    put64(&mut buf, text + 24, TEXT as u64);
    put64(&mut buf, text + 32, CODE.len() as u64);
    put64(&mut buf, text + 48, 1);

    let names = TABLE + 128;
    put32(&mut buf, names, 7);
    put32(&mut buf, names + 4, 3);
    put64(&mut buf, names + 24, NAMES as u64);
    put64(&mut buf, names + 32, STRINGS.len() as u64);
    put64(&mut buf, names + 48, 1);
    buf
}
