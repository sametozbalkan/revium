#!/usr/bin/env python3
"""Generate 20 passive stripped x86-64 ELF64 and PE32+ fixtures for R4.16.

Zero symbols, zero debug sections, deterministic byte output.
Never executed.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

ELF_ENTRY = 0x2000
PE_IMAGE_BASE = 0x1_4000_0000
PE_ENTRY = PE_IMAGE_BASE + 0x1000


def build_elf(code: bytes) -> bytes:
    """Minimal stripped ELF64 x86-64 executable with one R|X PT_LOAD at VA 0x2000."""
    seg_off = 0x100
    buf = bytearray(seg_off + len(code))
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", buf, 16, 2, 62, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    struct.pack_into("<QQQ", buf, 24, ELF_ENTRY, 64, 0)  # e_entry, e_phoff, e_shoff=0
    struct.pack_into("<HHHH", buf, 52, 64, 56, 1, 0)  # ehsize, phentsize, phnum, shentsize
    # PT_LOAD at offset 64
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        seg_off,
        ELF_ENTRY,
        ELF_ENTRY,
        len(code),
        len(code),
        1,  # p_align = 1
    )
    buf[seg_off:] = code
    return bytes(buf)


def build_pe(code: bytes) -> bytes:
    """Minimal stripped PE32+ x86-64 executable with one .text section at RVA 0x1000."""
    assert len(code) <= 0x200
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", buf, 0x84, 0x8664, 1)  # Machine=AMD64, NumberOfSections=1
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)  # OptHdrSize=240, Characteristics
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    struct.pack_into("<II", buf, 0x9C, 0x200, 0)  # SizeOfCode, SizeOfInitializedData
    struct.pack_into("<II", buf, 0xA8, 0x1000, 0x1000)  # EntryPoint, BaseOfCode
    struct.pack_into("<QII", buf, 0xB0, PE_IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    struct.pack_into("<II", buf, 0xD0, 0x2000, 0x200)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", buf, 0xDC, 3)  # Subsystem CUI
    struct.pack_into("<QQQQ", buf, 0xE0, 0x10_0000, 0x1000, 0x10_0000, 0x1000)
    struct.pack_into("<I", buf, 0x104, 16)  # NumberOfRvaAndSizes
    # Section header at 0x188
    buf[0x188:0x190] = b".text\0\0\0"
    struct.pack_into("<IIII", buf, 0x190, len(code), 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, 0x1AC, 0x6000_0020)  # CNT_CODE | MEM_EXECUTE | MEM_READ
    buf[0x200 : 0x200 + len(code)] = code
    return bytes(buf)


def archetype_code(name: str, pe: bool) -> bytes:
    """Return exact x86-64 machine bytes for each archetype under SysV (pe=False) or Win64 (pe=True)."""
    # SysV args: #1=rdi(7), #2=rsi(6), #3=rdx(2), #4=rcx(1)
    # Win64 args: #1=rcx(1), #2=rdx(2), #3=r8(8), #4=r9(9)
    base = 1 if pe else 7  # rcx vs rdi

    if name == "fixed_struct_copy":
        # mov r8, arg1; mov eax, [r8]; movzx edx, word [r8+4]; movsx ecx, byte [r8+6];
        # mov r9, [r8+8]; add eax, edx; add eax, ecx; ret
        mov_r8_arg1 = bytes([0x49, 0x89, 0xC8 if pe else 0xF8])
        return (
            mov_r8_arg1
            + bytes([0x41, 0x8B, 0x00])  # mov eax, [r8]
            + bytes([0x41, 0x0F, 0xB7, 0x50, 0x04])  # movzx edx, word [r8+4]
            + bytes([0x41, 0x0F, 0xBE, 0x48, 0x06])  # movsx ecx, byte [r8+6]
            + bytes([0x4D, 0x8B, 0x48, 0x08])  # mov r9, [r8+8]
            + bytes([0x01, 0xD0, 0x01, 0xC8, 0xC3])  # add eax, edx; add eax, ecx; ret
        )

    if name == "overlap_conflict":
        # mov eax, [arg1]; movzx edx, word [arg1+2]; add eax, edx; ret
        return bytes([0x8B, base, 0x0F, 0xB7, 0x50 | base, 0x02, 0x01, 0xD0, 0xC3])

    if name == "changed_base_conflict":
        # test eax, eax; jz +5; mov r8, arg1; jmp +3; mov r8, arg2; mov eax, [r8+0x18]; ret
        first = 0xC8 if pe else 0xF8
        second = 0xD0 if pe else 0xF0
        return bytes(
            [
                0x85,
                0xC0,
                0x74,
                0x05,
                0x49,
                0x89,
                first,
                0xEB,
                0x03,
                0x49,
                0x89,
                second,
                0x41,
                0x8B,
                0x40,
                0x18,
                0xC3,
            ]
        )

    if name == "ambiguous_struct_or_array":
        # mov eax, [arg1]; mov edx, [arg1+4]; add eax, edx; ret
        return bytes([0x8B, base, 0x8B, 0x50 | base, 0x04, 0x01, 0xD0, 0xC3])

    if name == "strided_array":
        # mov rax, [arg1 + arg2*8 + 0x18]; ret
        # SIB: scale=8(11), index=rsi(6)/rdx(2), base=rdi(7)/rcx(1)
        sib = 0xD1 if pe else 0xF7
        return bytes([0x48, 0x8B, 0x44, sib, 0x18, 0xC3])

    if name == "skipped_param_abi":
        # Use ONLY slots #2 and #3 (skip slot #1 completely!)
        if pe:
            # mov eax, edx; add eax, r8d; ret
            return bytes([0x89, 0xD0, 0x44, 0x01, 0xC0, 0xC3])
        # mov eax, esi; add eax, edx; ret
        return bytes([0x89, 0xF0, 0x01, 0xD0, 0xC3])

    if name == "scratch_no_param":
        # xor ecx, ecx; xor edi, edi; mov eax, 42; add eax, ecx; add eax, edi; ret
        return bytes([0x31, 0xC9, 0x31, 0xFF, 0xB8, 42, 0, 0, 0, 0x01, 0xC8, 0x01, 0xF8, 0xC3])

    if name == "signed_unsigned_conflict":
        # movsx eax, word [arg1+4]; movzx edx, word [arg1+4]; add eax, edx; ret
        return bytes(
            [
                0x0F,
                0xBF,
                0x40 | base,
                0x04,
                0x0F,
                0xB7,
                0x50 | base,
                0x04,
                0x01,
                0xD0,
                0xC3,
            ]
        )

    if name == "field_read_write_copy":
        # mov eax, [arg1]; add eax, 7; mov [arg1+4], eax; ret
        return bytes([0x8B, base, 0x83, 0xC0, 0x07, 0x89, 0x40 | base, 0x04, 0xC3])

    if name == "pointer_return_and_fields":
        # mov rax, [arg1+8]; add rax, arg2; mov [arg1+16], rax; ret
        field = 0x41 if pe else 0x47
        second = 0xD0 if pe else 0xF0
        return bytes(
            [0x48, 0x8B, field, 0x08, 0x48, 0x01, second, 0x48, 0x89, field, 0x10, 0xC3]
        )

    raise ValueError(f"unknown archetype: {name}")


ARCHETYPES = [
    "fixed_struct_copy",
    "overlap_conflict",
    "changed_base_conflict",
    "ambiguous_struct_or_array",
    "strided_array",
    "skipped_param_abi",
    "scratch_no_param",
    "signed_unsigned_conflict",
    "field_read_write_copy",
    "pointer_return_and_fields",
]


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: fixtures.py <output_dir>")
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name in ARCHETYPES:
        for pe, ext, abi in [(False, "elf", "sysv_amd64"), (True, "exe", "win64")]:
            code = archetype_code(name, pe)
            raw = build_pe(code) if pe else build_elf(code)
            fname = f"{name}.{ext}"
            (out_dir / fname).write_bytes(raw)
            manifest.append(
                {
                    "id": f"{name}_{ext}",
                    "archetype": name,
                    "file": fname,
                    "abi": abi,
                    "format": "PE32+" if pe else "ELF64",
                    "entry_va": hex(PE_ENTRY if pe else ELF_ENTRY),
                    "code_hex": code.hex(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(manifest)} stripped fixtures to {out_dir}")


if __name__ == "__main__":
    main()
