//! Inert display examples. Both formats have the same instruction offsets.
use super::{put16, put32, put64, specimen};

// +0 calls draw, +5 can skip to the shared tail, +7 returns.
// +16 takes the address of Preview, +23 reads 40, +29 joins the tail.
// +32 is an unresolved indirect jump. Padding is deliberately unreachable.
const DEMO: &[u8] = &[
    0xe8, 11, 0, 0, 0, 0x75, 25, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x8d, 0x0d, 0xe9, 0x0f, 0, 0,
    0x8b, 0x05, 0xeb, 0x0f, 0, 0, 0xeb, 1, 0, 0xff, 0xe0,
];

pub fn elf_specimen() -> Vec<u8> {
    let mut b = specimen();
    let sh = b.len();
    let start = 0x1100;
    let va = 0x3ff100;
    b.resize(start + DEMO.len(), 0);
    put64(&mut b, 24, va);
    put16(&mut b, 56, 2);
    put16(&mut b, 60, 6);
    b.copy_within(64..120, 120);
    put32(&mut b, 68, 5);
    for (offset, value) in [
        (72, start as u64),
        (80, va),
        (88, va),
        (96, DEMO.len() as u64),
        (104, DEMO.len() as u64),
    ] {
        put64(&mut b, offset, value);
    }
    // Append an allocated executable section and bind the existing names to it.
    put32(&mut b, sh + 4, 1);
    put64(&mut b, sh + 8, 6);
    put64(&mut b, sh + 16, va);
    put64(&mut b, sh + 24, start as u64);
    put64(&mut b, sh + 32, DEMO.len() as u64);
    put64(&mut b, sh + 48, 1);
    for (sym, offset, len) in [(0x128 + 24, 16, 15), (0x128 + 48, 0, 8)] {
        b[sym + 4] = 0x12;
        put16(&mut b, sym + 6, 5);
        put64(&mut b, sym + 8, va + offset);
        put64(&mut b, sym + 16, len);
    }
    b[start..].copy_from_slice(DEMO);
    b
}

pub fn pe_specimen() -> Vec<u8> {
    let mut b = vec![0u8; 0x600];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x8664);
    put16(&mut b, 0x86, 2);
    put16(&mut b, 0x94, 240);
    put16(&mut b, 0x96, 0x0022);
    put16(&mut b, 0x98, 0x020b);
    put32(&mut b, 0x9c, 0x200);
    put32(&mut b, 0xa0, 0x200);
    put32(&mut b, 0xa8, 0x1000);
    put32(&mut b, 0xac, 0x1000);
    put64(&mut b, 0xb0, 0x1_4000_0000);
    put32(&mut b, 0xb8, 0x1000);
    put32(&mut b, 0xbc, 0x200);
    put16(&mut b, 0xc0, 6);
    put16(&mut b, 0xc8, 6);
    put32(&mut b, 0xd0, 0x3000);
    put32(&mut b, 0xd4, 0x200);
    put16(&mut b, 0xdc, 3);
    put64(&mut b, 0xe0, 0x10_0000);
    put64(&mut b, 0xe8, 0x1000);
    put64(&mut b, 0xf0, 0x10_0000);
    put64(&mut b, 0xf8, 0x1000);
    put32(&mut b, 0x104, 16);
    b[0x188..0x190].copy_from_slice(b".text\0\0\0");
    put32(&mut b, 0x190, 0x200);
    put32(&mut b, 0x194, 0x1000);
    put32(&mut b, 0x198, 0x200);
    put32(&mut b, 0x19c, 0x200);
    put32(&mut b, 0x1ac, 0x6000_0020);
    b[0x1b0..0x1b8].copy_from_slice(b".rdata\0\0");
    put32(&mut b, 0x1b8, 0x220);
    put32(&mut b, 0x1bc, 0x2000);
    put32(&mut b, 0x1c0, 0x200);
    put32(&mut b, 0x1c4, 0x400);
    put32(&mut b, 0x1d4, 0x4000_0040);
    b[0x400..0x408].copy_from_slice(b"Preview\0");
    put32(&mut b, 0x408, 40);
    // The .rdata tail has no file bytes. VirtualSize exceeds SizeOfRawData.
    b[0x200..0x200 + DEMO.len()].copy_from_slice(DEMO);
    b
}
/// One independent two-path choice per three bytes, ending at a common return.
/// Use only the load map from A1. Drop its old section table and text.
pub fn wide_specimen(choices: usize) -> Vec<u8> {
    let mut bytes = super::stripped_specimen();
    bytes.truncate(0x100);
    put64(&mut bytes, 24, 0x2000);
    put64(&mut bytes, 40, 0);
    put16(&mut bytes, 60, 0);
    put16(&mut bytes, 62, 0);
    for _ in 0..choices {
        bytes.extend_from_slice(&[0x75, 1, 0x90]);
    }
    bytes.push(0xc3);
    let len = (bytes.len() - 0x100) as u64;
    put64(&mut bytes, 96, len);
    put64(&mut bytes, 104, len);
    bytes
}
/// An inert arithmetic example. Compute ((a == b) ? a + b : a - b) XOR b.
/// Both arms use modulo 2^32 arithmetic. No entrypoint is ever executed.
pub fn diamond(pe: bool) -> Vec<u8> {
    let code = [
        0x89, 0xf8, 0x39, 0xf7, 0x75, 4, 0x01, 0xf0, 0xeb, 2, 0x29, 0xf0, 0x31, 0xf0, 0xc3,
    ];
    arithmetic(pe, &code)
}

/// A pure post-test sum, starting at the seed and adding 0 through n-1.
pub fn sum_loop(pe: bool) -> Vec<u8> {
    arithmetic(
        pe,
        &[
            0x89, 0xf8, 0xb9, 0, 0, 0, 0, // accumulator and counter
            0x01, 0xc8, 0x83, 0xc1, 1, 0x39, 0xf1, 0x75,
            0xf7, // add, increment, compare, repeat
            0xc3,
        ],
    )
}

/// Signed minimum followed by two short-circuited guards and a shared return.
pub fn range(pe: bool) -> Vec<u8> {
    let (first, cmp, second, test, again) = if pe {
        (0xc8, 0xd1, 0xc2, 0xd2, 0xc8)
    } else {
        (0xf8, 0xf7, 0xc6, 0xf6, 0xf8)
    };
    arithmetic(
        pe,
        &[
            0x89, first, 0x39, cmp, 0x0f, 0x4f, second, 0x85, test, 0x74, 9, 0x39, again, 0x74, 5,
            0x35, 0xff, 0, 0, 0, 0xc3,
        ],
    )
}

/// Read two words from the same proven sixteen-element array.
pub fn palette(pe: bool) -> Vec<u8> {
    let (mut b, data, mask, base, index) = if pe {
        (pe_specimen(), 0x400, 0xe1, 0x15, 0x8a)
    } else {
        let mut b = elf_specimen();
        // Expanding .rodata would overwrite the old .strtab and null
        // symbol. Relocate both tables into the gap before .text.
        let sh = u64::from_le_bytes(b[40..48].try_into().unwrap()) as usize;
        put64(&mut b, sh + 64 + 32, 64);
        put64(&mut b, sh + 2 * 64 + 24, 0x400);
        put64(&mut b, sh + 2 * 64 + 32, 48);
        put64(&mut b, sh + 3 * 64 + 24, 0x440);
        put64(&mut b, sh + 3 * 64 + 32, 9);
        b.copy_within(0x128 + 48..0x128 + 72, 0x418);
        put32(&mut b, 0x418, 1);
        put64(&mut b, 0x428, 17);
        b[0x440..0x449].copy_from_slice(b"\0palette\0");
        put64(&mut b, 152, 64);
        put64(&mut b, 160, 64);
        (b, 0x100, 0xe7, 0x0d, 0xb9)
    };
    let code = if pe { 0x200 } else { 0x1100 };
    let body = [
        0x83, mask, 15, 0x48, 0x8d, base, 0xf6, 0x0f, 0, 0, 0x8b, 4, index, 3, 4, index, 0xc3,
    ];
    b[code..code + DEMO.len()].fill(0);
    b[code..code + body.len()].copy_from_slice(&body);
    for i in 0..16 {
        put32(&mut b, data + i * 4, i as u32 * 0x10001 + 3);
    }
    b
}

/// Signed byte, unsigned halfword and signed halfword from one incoming base.
pub fn lanes(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    arithmetic(
        pe,
        &[
            0x0f,
            0xbe,
            0x40 | base,
            1,
            0x0f,
            0xb7,
            0x50 | base,
            2,
            0x01,
            0xd0,
            0x0f,
            0xbf,
            0x50 | base,
            4,
            0x01,
            0xd0,
            0xc3,
        ],
    )
}

/// Two distinct arithmetic leaves. The second consumes EAX returned by the first.
pub fn relay(pe: bool) -> Vec<u8> {
    let (arg1, arg2) = if pe { (0xc8, 0xc2) } else { (0xf8, 0xc6) };
    arithmetic(
        pe,
        &[
            0xe8, 9, 0, 0, 0, // call +14
            0xe8, 10, 0, 0, 0, // call +20
            0x83, 0xc0, 9, 0xc3, // add eax,9 and return
            0x89, arg1, 0x83, 0xc0, 3, 0xc3, // first + 3
            0x0f, 0xaf, arg2, 0xc3, // multiply by second
        ],
    )
}

/// A direct call to a leaf extracting the low half of the first argument.
/// The caller rotates the return word by five bits and adds the second input.
pub fn halves(pe: bool) -> Vec<u8> {
    let (source, add) = if pe { (0xc1, 0xd0) } else { (0xc7, 0xf0) };
    arithmetic(
        pe,
        &[
            0xe8, 6, 0, 0, 0, 0xc1, 0xc0, 5, 0x01, add, 0xc3, 0x0f, 0xb7, source, 0xc3,
        ],
    )
}

pub fn record(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    arithmetic(
        pe,
        &[
            0x0f,
            0xb6,
            0x40 + base,
            10,
            0x0f,
            0xb7,
            0x50 + base,
            12,
            0x01,
            0xd0,
            0xc3,
        ],
    )
}

/// Add both inputs and subtract one modulo 2^64, then select by signed order.
pub fn tally(pe: bool) -> Vec<u8> {
    let (first, second, select) = if pe {
        (0xc8, 0xd0, 0xc2)
    } else {
        (0xf8, 0xf0, 0xc6)
    };
    arithmetic(
        pe,
        &[
            0x48, 0x89, first, // mov rax, arg1
            0x48, 0x01, second, // add rax, arg2
            0x48, 0x83, 0xe8, 1, // sub rax, 1
            0x48, 0x39, first, // cmp rax, arg1
            0x48, 0x0f, 0x4c, select, // cmovl rax, arg2
            0xc3,
        ],
    )
}

/// Read one 64-bit field, add the second argument, and write a disjoint field.
pub fn ledger(pe: bool) -> Vec<u8> {
    let (field, second) = if pe { (0x41, 0xd0) } else { (0x47, 0xf0) };
    arithmetic(
        pe,
        &[
            0x48, 0x8b, field, 8, // mov rax, [arg1 + 8]
            0x48, 0x01, second, // add rax, arg2
            0x48, 0x89, field, 16, // mov [arg1 + 16], rax
            0xc3,
        ],
    )
}

/// One decoded indexed read whose runtime address is unresolved.
pub fn stride(pe: bool) -> Vec<u8> {
    let sib = if pe { 0xd1 } else { 0xf7 };
    arithmetic(pe, &[0x48, 0x8b, 0x44, sib, 0x18, 0xc3])
}

/// Both paths copy the same entry register to r8 unless the second uses arg2.
pub fn base_flow(pe: bool, conflict: bool) -> Vec<u8> {
    let (first, second) = if pe { (0xc8, 0xd0) } else { (0xf8, 0xf0) };
    arithmetic(
        pe,
        &[
            0x85,
            0xc0,
            0x74,
            5, // test eax, eax, then branch
            0x49,
            0x89,
            first,
            0xeb,
            3,
            0x49,
            0x89,
            if conflict { second } else { first },
            0x41,
            0x8b,
            0x40,
            0x18,
            0xc3, // mov eax, [r8 + 24], ret
        ],
    )
}

/// One indexed update and a comparison, followed by address arithmetic only.
pub fn update(pe: bool) -> Vec<u8> {
    let (sib, base) = if pe { (0xd1, 0x79) } else { (0xf7, 0x7f) };
    arithmetic(
        pe,
        &[
            0x48, 0x83, 0x44, sib, 0x18, 1, // add qword [arg1 + arg2*8 + 24], 1
            0x83, base, 0xfc, 0, // cmp dword [arg1 - 4], 0
            0x48, 0x8d, 0x44, sib, 0x18, // lea rax, [arg1 + arg2*8 + 24]
            0xc3,
        ],
    )
}

/// Return the smaller unsigned input rotated by the low five bits of the second.
pub fn blend(pe: bool) -> Vec<u8> {
    let (load, cmp, source, count) = if pe {
        (0xd0, 0xd1, 0xc1, 0xd1)
    } else {
        (0xf0, 0xf7, 0xc7, 0xf1)
    };
    arithmetic(
        pe,
        &[
            0x89, load, 0x39, cmp, 0x0f, 0x46, source, 0x89, count, 0xd3, 0xc0, 0xc3,
        ],
    )
}

/// Index four constant weights with the low two bits of the first argument.
pub fn weights(pe: bool) -> Vec<u8> {
    let (mut b, code, data, mask, index) = if pe {
        (pe_specimen(), 0x200, 0x400, 0xe1, 0x08)
    } else {
        (elf_specimen(), 0x1100, 0x100, 0xe7, 0x38)
    };
    let body = [
        0x83, mask, 3, 0x48, 0x8d, 0x05, 0xf6, 0x0f, 0, 0, 0x0f, 0xb6, 0x04, index, 0xc3,
    ];
    b[code..code + DEMO.len()].fill(0);
    b[code..code + body.len()].copy_from_slice(&body);
    b[data..data + 4].copy_from_slice(&[3, 11, 17, 29]);
    b
}

/// One local word, read back as a signed byte and an unsigned halfword.
pub fn local_word(pe: bool) -> Vec<u8> {
    arithmetic(
        pe,
        &[
            0x89, 0x7c, 0x24, 0xfc, 0x0f, 0xbe, 0x44, 0x24, 0xfc, 0x0f, 0xb7, 0x4c, 0x24, 0xfe,
            0x01, 0xc8, 0xc3,
        ],
    )
}

pub fn arithmetic(pe: bool, code: &[u8]) -> Vec<u8> {
    if pe {
        let mut bytes = pe_specimen();
        bytes[0x200..0x400].fill(0);
        bytes[0x200..0x200 + code.len()].copy_from_slice(code);
        bytes
    } else {
        let mut bytes = wide_specimen(0);
        bytes.truncate(0x100);
        bytes.extend_from_slice(code);
        put64(&mut bytes, 96, code.len() as u64);
        put64(&mut bytes, 104, code.len() as u64);
        bytes
    }
}

/// A zero-trip countdown with separate test and update blocks.
/// PE and ELF use their respective first and second integer registers.
pub fn countdown(pe: bool) -> Vec<u8> {
    let (first, test, add, dec) = if pe {
        (0xc8, 0xd2, 0xd0, 0xea)
    } else {
        (0xf8, 0xf6, 0xf0, 0xee)
    };
    arithmetic(
        pe,
        &[
            0x89, first, 0x85, test, 0x74, 10, 0x6b, 0xc0, 37, 0x01, add, 0x83, dec, 1, 0xeb, 0xf2,
            0xc3,
        ],
    )
}

/// Store once, branch, then reload the same word after the merge.
pub fn saved_word(pe: bool) -> Vec<u8> {
    let (store, cmp, first, second) = if pe {
        (0x4c, 0xd1, 0xc8, 0xd0)
    } else {
        (0x7c, 0xf7, 0xf8, 0xf0)
    };
    arithmetic(
        pe,
        &[
            0x89, store, 0x24, 0xf8, 0x39, cmp, 0x75, 4, 0x89, second, 0xeb, 4, 0x89, first, 0x31,
            second, 0x8b, 0x4c, 0x24, 0xf8, 0x01, 0xc8, 0xc3,
        ],
    )
}

/// A direct helper computes a product, then returns to the caller's final add.
pub fn leaf(pe: bool) -> Vec<u8> {
    let (add, mul, mov) = if pe {
        (0xc1, 0xca, 0xc8)
    } else {
        (0xc7, 0xfe, 0xf8)
    };
    arithmetic(
        pe,
        &[
            0x83, add, 3, 0xe8, 4, 0, 0, 0, 0x83, 0xc0, 9, 0xc3, 0x0f, 0xaf, mul, 0x89, mov, 0x83,
            0xf0, 85, 0xc3,
        ],
    )
}

pub fn fields(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    arithmetic(
        pe,
        &[
            0x8b,
            base,
            0x8b,
            0x50 + base,
            4,
            0x21,
            0xd0,
            0x83,
            0xf0,
            21,
            0xc3,
        ],
    )
}

pub fn cases(pe: bool) -> Vec<u8> {
    let cmp = if pe { 0xf9 } else { 0xff };
    arithmetic(
        pe,
        &[
            0x83, cmp, 1, 0x74, 11, 0x83, cmp, 2, 0x74, 12, 0xb8, 99, 0, 0, 0, 0xc3, 0xb8, 10, 0,
            0, 0, 0xc3, 0xb8, 20, 0, 0, 0, 0xc3,
        ],
    )
}

/// Two post-test loops, positive dimensions only. R8D holds the inner counter.
pub fn grid(pe: bool) -> Vec<u8> {
    let (mov, add, dec) = if pe {
        (0xd0, 0xc8, 0xe9)
    } else {
        (0xf0, 0xf8, 0xef)
    };
    arithmetic(
        pe,
        &[
            0xb8, 0, 0, 0, 0, 0x41, 0x89, mov, 0x44, 0x31, 0xc0, 1, add, 0x41, 0x83, 0xe8, 1, 0x75,
            0xf5, 0x83, dec, 1, 0x75, 0xed, 0xc3,
        ],
    )
}

/// Alternate between two paths back to the same header.
pub fn latches(pe: bool) -> Vec<u8> {
    let (mov, test, odd, dec) = if pe {
        (0xc8, 0xd2, 0xc2, 0xea)
    } else {
        (0xf8, 0xf6, 0xc6, 0xee)
    };
    arithmetic(
        pe,
        &[
            0x89, mov, 0x85, test, 0x74, 22, 0x40, 0xf6, odd, 1, 0x74, 8, 0x83, 0xc0, 3, 0x83, dec,
            1, 0xeb, 0xee, 0x83, 0xc0, 5, 0x83, dec, 1, 0xeb, 0xe6, 0xc3,
        ],
    )
}

/// Single word stored once before entering the loop.
pub fn invariant(pe: bool) -> Vec<u8> {
    let (store, test, dec) = if pe {
        (0x4c, 0xd2, 0xea)
    } else {
        (0x7c, 0xf6, 0xee)
    };
    arithmetic(
        pe,
        &[
            0x89, store, 0x24, 0xf8, 0xb8, 0, 0, 0, 0, 0x85, test, 0x74, 11, 0x8b, 0x4c, 0x24,
            0xf8, 1, 0xc8, 0x83, dec, 1, 0xeb, 0xf1, 0xc3,
        ],
    )
}

/// An explicit frame with a local word holding the first argument.
pub fn frame(pe: bool) -> Vec<u8> {
    let source = if pe { 0x4d } else { 0x7d };
    arithmetic(
        pe,
        &[
            0x55, // push rbp
            0x48, 0x89, 0xe5, // mov rbp,rsp
            0x48, 0x83, 0xec, 16, // sub rsp,16
            0x89, source, 0xfc, // mov [rbp-4],arg1
            0x8b, 0x45, 0xfc, // mov eax,[rbp-4]
            0x48, 0x83, 0xc4, 16, // add rsp,16
            0x5d, 0xc3, // pop rbp; ret
        ],
    )
}

/// A frame-pointer-free caller with an ABI-aligned call to a local leaf.
pub fn frame_call(pe: bool) -> Vec<u8> {
    let mut code = vec![0x53]; // push rbx
    if pe {
        code.extend_from_slice(&[0x48, 0x83, 0xec, 32]); // sub rsp,32
    }
    let skip = if pe { 6 } else { 2 };
    code.extend_from_slice(&[0xe8, skip, 0, 0, 0]);
    if pe {
        code.extend_from_slice(&[0x48, 0x83, 0xc4, 32]); // add rsp,32
    }
    code.extend_from_slice(&[0x5b, 0xc3]); // pop rbx; ret
    code.extend_from_slice(&[0x89, if pe { 0xc8 } else { 0xf8 }, 0xc3]); // mov eax,arg1; ret
    arithmetic(pe, &code)
}
