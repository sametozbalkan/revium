#!/usr/bin/env python3
"""Deterministic generator for R4.18.3 large-file, cache & recovery fixtures.

Pure Python stdlib — zero external packages. Generates passive, non-executed
x86-64 ELF64 and PE32+ binaries plus a synthetic legacy SQLite v4 project
into a gitignored workdir (default: `target/r4183-fixtures/`). Large 72 MiB
binaries are never committed to git; they are generated deterministically on
demand using sparse zero regions with reproducible streaming SHA-256 digests.

Optionally writes withheld expected ground truth to
`evaluation/r4183/reference.json` when `--write-reference` is supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4183-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4183/reference.json")

MIB = 1024 * 1024
LARGE_SIZE = 72 * MIB          # 75,497,472 bytes (> 64 MiB old limit)
CEILING_OVER_SIZE = 512 * MIB + 4096  # 536,875,008 bytes (> 512 MiB hard cap)

ELF_CODE_VA = 0x401000
ELF_CODE_FILE = 0x1000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400

HASH_CHUNK = MIB

# SysV AMD64 arithmetic stubs:
#   add_const(edi) -> edi + 0x2a  (modified variant: edi + 0x37 or 0x55)
#   xor_mix(edi, esi) -> (edi ^ esi) + 0x11
ELF_ADD_CONST_IMM_BASE = 0x2A
ELF_ADD_CONST_IMM_LARGE_MOD = 0x37
ELF_ADD_CONST_IMM_COMPACT_MOD = 0x55

# Win64 arithmetic stubs:
#   win_add_const(ecx) -> ecx + 0x19
#   win_xor_mix(ecx, edx) -> (ecx ^ edx) + 0x07
PE_ADD_CONST_IMM = 0x19
PE_XOR_MIX_IMM = 0x07


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


def put_i32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<i", buf, off, val)


def streaming_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def elf_header(
    buf: bytearray,
    *,
    entry: int,
    phoff: int,
    phnum: int,
    shoff: int,
    shnum: int,
    shstrndx: int,
) -> None:
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        2,          # ET_EXEC
        62,         # EM_X86_64
        1,          # EV_CURRENT
        entry,
        phoff,
        shoff,
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        phnum,
        64,         # e_shentsize
        shnum,
        shstrndx,
    )


def elf_phdr(
    buf: bytearray,
    index: int,
    p_type: int,
    p_flags: int,
    p_offset: int,
    p_vaddr: int,
    p_filesz: int,
    p_memsz: int | None = None,
    p_align: int = 0x1000,
) -> None:
    if p_memsz is None:
        p_memsz = p_filesz
    at = 64 + index * 56
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        at,
        p_type,
        p_flags,
        p_offset,
        p_vaddr,
        p_vaddr,
        p_filesz,
        p_memsz,
        p_align,
    )


def elf_shdr(
    buf: bytearray,
    shoff: int,
    index: int,
    sh_name: int,
    sh_type: int,
    sh_flags: int,
    sh_addr: int,
    sh_offset: int,
    sh_size: int,
    sh_link: int = 0,
    sh_info: int = 0,
    sh_addralign: int = 1,
    sh_entsize: int = 0,
) -> None:
    at = shoff + index * 64
    struct.pack_into(
        "<IIQQQQIIQQ",
        buf,
        at,
        sh_name,
        sh_type,
        sh_flags,
        sh_addr,
        sh_offset,
        sh_size,
        sh_link,
        sh_info,
        sh_addralign,
        sh_entsize,
    )


def build_elf_text(add_imm: int) -> tuple[bytes, list[tuple[str, int, int]]]:
    """Two clean SysV AMD64 leaf functions at 0x401000 and 0x401020."""
    text = bytearray(0x100)
    # add_const(edi): mov eax, edi; add eax, imm8; ret
    fn1 = bytes([0x89, 0xF8, 0x83, 0xC0, add_imm & 0xFF, 0xC3])
    text[0x00 : 0x00 + len(fn1)] = fn1
    # xor_mix(edi, esi): mov eax, edi; xor eax, esi; add eax, 0x11; ret
    fn2 = bytes([0x89, 0xF8, 0x31, 0xF0, 0x83, 0xC0, 0x11, 0xC3])
    text[0x20 : 0x20 + len(fn2)] = fn2
    funcs = [
        ("add_const", ELF_CODE_VA + 0x00, len(fn1)),
        ("xor_mix", ELF_CODE_VA + 0x20, len(fn2)),
    ]
    return bytes(text), funcs


def build_eh_frame_blob(meta_va: int, fdes: list[tuple[int, int]]) -> tuple[bytes, int]:
    """Build valid PT_GNU_EH_FRAME header + CIE + FDEs at `meta_va`."""
    hdr_len = 12 + 8 * len(fdes)
    cie_off = align_up(hdr_len, 4)
    cie_bytes = bytes([
        16, 0, 0, 0,  # CIE length
        0, 0, 0, 0,   # CIE ID = 0
        1,            # version = 1
        ord("z"), ord("R"), 0,
        1,            # code_alignment_factor = 1
        0x78,         # data_alignment_factor = -8
        16,           # return_address_register = rip
        1,            # augmentation length = 1
        0x1B,         # FDE encoding: DW_EH_PE_pcrel | DW_EH_PE_sdata4
        0, 0, 0,      # padding to 20 bytes total
    ])
    blob = bytearray(cie_off + len(cie_bytes))
    blob[0] = 1     # version
    blob[1] = 0x1B  # eh_frame_ptr_enc: pcrel | sdata4
    blob[2] = 0x03  # fde_count_enc: udata4
    blob[3] = 0x3B  # table_enc: datarel | sdata4
    put_i32(blob, 4, cie_off - 4)
    put32(blob, 8, len(fdes))
    blob[cie_off : cie_off + len(cie_bytes)] = cie_bytes

    fde_offsets: list[int] = []
    for va, size in fdes:
        off = len(blob)
        fde_offsets.append(off)
        fde = bytearray(20)
        put32(fde, 0, 16)
        put32(fde, 4, off + 4 - cie_off)
        put_i32(fde, 8, va - (meta_va + off + 8))
        put32(fde, 12, size)
        blob.extend(fde)

    for idx, (va, _size) in enumerate(fdes):
        tbl_at = 12 + 8 * idx
        put_i32(blob, tbl_at, va - meta_va)
        put_i32(blob, tbl_at + 4, (meta_va + fde_offsets[idx]) - meta_va)

    return bytes(blob), hdr_len


def build_strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode("ascii") + b"\x00")
    return bytes(out), offsets


def build_symtab(funcs: list[tuple[str, int, int]]) -> tuple[bytes, bytes]:
    strtab, str_off = build_strtab([name for name, _, _ in funcs])
    symtab = bytearray(24)  # STN_UNDEF
    for name, va, size in funcs:
        entry = struct.pack(
            "<IBBHQQ",
            str_off[name],
            (1 << 4) | 2,  # STB_GLOBAL | STT_FUNC
            0,             # STV_DEFAULT
            1,             # shndx = .text
            va,
            size,
        )
        symtab.extend(entry)
    return bytes(symtab), strtab


def write_elf_image(
    path: Path,
    *,
    add_imm: int,
    total_size: int,
    rodata_size: int,
    meta_off: int,
    meta_va: int,
    sh_page_off: int,
) -> dict[str, Any]:
    """Write a valid ELF64 binary with .text, zero-filled .rodata, .eh_frame, and .symtab."""
    text_bytes, funcs = build_elf_text(add_imm)
    fdes = [(va, size) for _, va, size in funcs]
    eh_blob, eh_hdr_len = build_eh_frame_blob(meta_va, fdes)
    assert len(eh_blob) <= 0x800

    symtab_bytes, strtab_bytes = build_symtab(funcs)
    shstr_bytes, shstr_off = build_strtab(
        [".text", ".rodata", ".eh_frame_hdr", ".eh_frame", ".symtab", ".strtab", ".shstrtab"]
    )

    # Header page (0x0..0x1000)
    hdr_page = bytearray(0x1000)
    elf_header(
        hdr_page,
        entry=ELF_CODE_VA,
        phoff=64,
        phnum=5,
        shoff=sh_page_off,
        shnum=8,
        shstrndx=7,
    )
    # PT_LOAD 0: headers (R)
    elf_phdr(hdr_page, 0, 1, 4, 0x0, 0x400000, 0x1000, 0x1000)
    # PT_LOAD 1: .text (R|X)
    elf_phdr(hdr_page, 1, 1, 5, ELF_CODE_FILE, ELF_CODE_VA, 0x1000, 0x1000)
    # PT_LOAD 2: .rodata (R)
    rodata_off = 0x2000
    rodata_va = 0x402000
    elf_phdr(hdr_page, 2, 1, 4, rodata_off, rodata_va, rodata_size, rodata_size)
    # PT_LOAD 3: .eh_frame_hdr + .eh_frame (R)
    elf_phdr(hdr_page, 3, 1, 4, meta_off, meta_va, 0x1000, 0x1000)
    # PT_GNU_EH_FRAME
    elf_phdr(hdr_page, 4, 0x6474E550, 4, meta_off, meta_va, eh_hdr_len, eh_hdr_len, 4)

    # .eh_frame_hdr + .eh_frame page
    meta_page = bytearray(0x1000)
    meta_page[0 : len(eh_blob)] = eh_blob

    # Section header + symtab/strtab/shstrtab page
    sh_page = bytearray(0x1000)
    sym_rel = 0x400
    str_rel = 0x600
    shstr_rel = 0x700
    sh_page[sym_rel : sym_rel + len(symtab_bytes)] = symtab_bytes
    sh_page[str_rel : str_rel + len(strtab_bytes)] = strtab_bytes
    sh_page[shstr_rel : shstr_rel + len(shstr_bytes)] = shstr_bytes

    elf_shdr(sh_page, 0, 0, 0, 0, 0, 0, 0, 0)
    elf_shdr(sh_page, 0, 1, shstr_off[".text"], 1, 6, ELF_CODE_VA, ELF_CODE_FILE, len(text_bytes), 0, 0, 16, 0)
    elf_shdr(sh_page, 0, 2, shstr_off[".rodata"], 1, 2, rodata_va, rodata_off, rodata_size, 0, 0, 16, 0)
    elf_shdr(sh_page, 0, 3, shstr_off[".eh_frame_hdr"], 1, 2, meta_va, meta_off, eh_hdr_len, 0, 0, 4, 0)
    elf_shdr(
        sh_page, 0, 4, shstr_off[".eh_frame"], 1, 2,
        meta_va + align_up(eh_hdr_len, 4), meta_off + align_up(eh_hdr_len, 4),
        len(eh_blob) - align_up(eh_hdr_len, 4), 0, 0, 8, 0,
    )
    elf_shdr(sh_page, 0, 5, shstr_off[".symtab"], 2, 0, 0, sh_page_off + sym_rel, len(symtab_bytes), 6, 1, 8, 24)
    elf_shdr(sh_page, 0, 6, shstr_off[".strtab"], 3, 0, 0, sh_page_off + str_rel, len(strtab_bytes), 0, 0, 1, 0)
    elf_shdr(sh_page, 0, 7, shstr_off[".shstrtab"], 3, 0, 0, sh_page_off + shstr_rel, len(shstr_bytes), 0, 0, 1, 0)

    # Sparse write for large .rodata region; exact file size & deterministic bytes
    with path.open("wb") as f:
        f.write(hdr_page)
        f.seek(ELF_CODE_FILE)
        f.write(text_bytes)
        f.seek(rodata_off + rodata_size - 8)
        f.write(b"REV4183\x00")
        f.seek(meta_off)
        f.write(meta_page)
        f.seek(sh_page_off)
        f.write(sh_page)
        f.truncate(total_size)

    return {
        "file": path.name,
        "format": "ELF64",
        "size": total_size,
        "sha256": streaming_sha256(path),
        "entry": ELF_CODE_VA,
        "add_imm": add_imm,
        "functions": [{"name": n, "va": va, "size": sz} for n, va, sz in funcs],
        "loads": [
            {"offset": 0, "va": 0x400000, "stored": 0x1000, "mapped": 0x1000, "executable": False},
            {"offset": ELF_CODE_FILE, "va": ELF_CODE_VA, "stored": 0x1000, "mapped": 0x1000, "executable": True},
            {"offset": rodata_off, "va": rodata_va, "stored": rodata_size, "mapped": rodata_size, "executable": False},
            {"offset": meta_off, "va": meta_va, "stored": 0x1000, "mapped": 0x1000, "executable": False},
        ],
    }


def build_pe_large_sparse(path: Path) -> dict[str, Any]:
    """Build a valid 72 MiB PE32+ x86-64 binary with .text, .pdata, .xdata, and large .rdata."""
    text_rva = PE_TEXT_RVA
    text_file = PE_TEXT_FILE
    text_raw_size = 0x1000

    pdata_rva = 0x2000
    pdata_file = 0x1400
    pdata_raw_size = 0x200

    xdata_rva = 0x3000
    xdata_file = 0x1600
    xdata_raw_size = 0x200

    rdata_rva = 0x4000
    rdata_file = 0x1800
    rdata_raw_size = LARGE_SIZE - rdata_file  # 0x47FE800

    size_of_image = align_up(rdata_rva + rdata_raw_size, 0x1000)

    # Win64 stubs
    fn1 = bytes([0x89, 0xC8, 0x83, 0xC0, PE_ADD_CONST_IMM, 0xC3])  # ecx + 0x19
    fn2 = bytes([0x89, 0xC8, 0x31, 0xD0, 0x83, 0xC0, PE_XOR_MIX_IMM, 0xC3])  # (ecx ^ edx) + 0x07
    text = bytearray(text_raw_size)
    text[0x00 : 0x00 + len(fn1)] = fn1
    text[0x20 : 0x20 + len(fn2)] = fn2

    pdata = bytearray(pdata_raw_size)
    struct.pack_into("<III", pdata, 0, text_rva + 0x00, text_rva + len(fn1), xdata_rva + 0x00)
    struct.pack_into("<III", pdata, 12, text_rva + 0x20, text_rva + 0x20 + len(fn2), xdata_rva + 0x08)

    xdata = bytearray(xdata_raw_size)
    # Minimal valid UNWIND_INFO v1, no prolog/codes/handler
    xdata[0:4] = bytes([0x01, 0x00, 0x00, 0x00])
    xdata[8:12] = bytes([0x01, 0x00, 0x00, 0x00])

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    put32(hdr, 0x3C, 0x80)
    pe_off = 0x80
    hdr[pe_off : pe_off + 4] = b"PE\x00\x00"
    coff = pe_off + 4
    num_sections = 4
    opt_size = 0xF0
    struct.pack_into(
        "<HHIIIHH",
        hdr,
        coff,
        0x8664,        # IMAGE_FILE_MACHINE_AMD64
        num_sections,
        0,             # TimeDateStamp
        0, 0,
        opt_size,
        0x0022,        # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )
    opt = coff + 20
    struct.pack_into("<H", hdr, opt, 0x020B)       # PE32+
    put32(hdr, opt + 4, text_raw_size)             # SizeOfCode
    put32(hdr, opt + 16, text_rva)                 # AddressOfEntryPoint
    put32(hdr, opt + 20, text_rva)                 # BaseOfCode
    put64(hdr, opt + 24, PE_IMAGE_BASE)            # ImageBase
    put32(hdr, opt + 32, 0x1000)                   # SectionAlignment
    put32(hdr, opt + 36, 0x200)                    # FileAlignment
    struct.pack_into("<HH", hdr, opt + 40, 6, 0)   # OS version
    struct.pack_into("<HH", hdr, opt + 48, 6, 0)   # Subsystem version
    put32(hdr, opt + 56, size_of_image)            # SizeOfImage
    put32(hdr, opt + 60, 0x400)                    # SizeOfHeaders
    struct.pack_into("<HH", hdr, opt + 68, 3, 0)   # Console, DllCharacteristics
    put64(hdr, opt + 72, 0x100000)                 # SizeOfStackReserve
    put64(hdr, opt + 80, 0x1000)                   # SizeOfStackCommit
    put64(hdr, opt + 88, 0x100000)                 # SizeOfHeapReserve
    put64(hdr, opt + 96, 0x1000)                   # SizeOfHeapCommit
    put32(hdr, opt + 108, 16)                      # NumberOfRvaAndSizes
    # Directory 3 = IMAGE_DIRECTORY_ENTRY_EXCEPTION (.pdata)
    put32(hdr, opt + 112 + 3 * 8, pdata_rva)
    put32(hdr, opt + 112 + 3 * 8 + 4, 24)

    sh_off = opt + opt_size
    sections = [
        (b".text\x00\x00\x00", text_raw_size, text_rva, text_raw_size, text_file, 0x60000020),
        (b".pdata\x00\x00", 24, pdata_rva, pdata_raw_size, pdata_file, 0x40000040),
        (b".xdata\x00\x00", 16, xdata_rva, xdata_raw_size, xdata_file, 0x40000040),
        (b".rdata\x00\x00", rdata_raw_size, rdata_rva, rdata_raw_size, rdata_file, 0x40000040),
    ]
    for i, (name, vsize, rva, rsize, rptr, chars) in enumerate(sections):
        at = sh_off + i * 40
        hdr[at : at + 8] = name
        struct.pack_into("<IIIIIIHHI", hdr, at + 8, vsize, rva, rsize, rptr, 0, 0, 0, 0, chars)

    with path.open("wb") as f:
        f.write(hdr)
        f.seek(text_file)
        f.write(text)
        f.seek(pdata_file)
        f.write(pdata)
        f.seek(xdata_file)
        f.write(xdata)
        f.seek(rdata_file + rdata_raw_size - 8)
        f.write(b"REVPE418")
        f.truncate(LARGE_SIZE)

    return {
        "file": path.name,
        "format": "PE32+",
        "size": LARGE_SIZE,
        "sha256": streaming_sha256(path),
        "entry": PE_IMAGE_BASE + text_rva,
        "add_imm": PE_ADD_CONST_IMM,
        "functions": [
            {"name": "win_add_const", "va": PE_IMAGE_BASE + text_rva + 0x00, "size": len(fn1)},
            {"name": "win_xor_mix", "va": PE_IMAGE_BASE + text_rva + 0x20, "size": len(fn2)},
        ],
    }


def build_corrupt_truncated_segment(path: Path) -> dict[str, Any]:
    """ELF64 claiming an 80 MiB PT_LOAD segment past an 8 KiB EOF."""
    buf = bytearray(0x2000)
    elf_header(buf, entry=ELF_CODE_VA, phoff=64, phnum=1, shoff=0, shnum=0, shstrndx=0)
    elf_phdr(buf, 0, 1, 5, 0x1000, ELF_CODE_VA, 0x5000000, 0x5000000)
    buf[0x1000:0x1006] = bytes([0x89, 0xF8, 0x83, 0xC0, 0x2A, 0xC3])
    path.write_bytes(buf)
    return {"file": path.name, "size": len(buf), "sha256": streaming_sha256(path), "expect_error": True}


def build_corrupt_huge_shnum(path: Path) -> dict[str, Any]:
    """ELF64 claiming e_shnum = 0xFFFF pointing past EOF."""
    buf = bytearray(0x2000)
    elf_header(buf, entry=ELF_CODE_VA, phoff=64, phnum=1, shoff=0x1800, shnum=0xFFFF, shstrndx=0)
    elf_phdr(buf, 0, 1, 5, 0x1000, ELF_CODE_VA, 0x1000, 0x1000)
    buf[0x1000:0x1006] = bytes([0x89, 0xF8, 0x83, 0xC0, 0x2A, 0xC3])
    path.write_bytes(buf)
    return {"file": path.name, "size": len(buf), "sha256": streaming_sha256(path), "expect_error": True}


def build_corrupt_over_512mib(path: Path) -> dict[str, Any]:
    """Sparse ELF64 whose size exceeds the 512 MiB hard ceiling (512 MiB + 4 KiB)."""
    hdr = bytearray(0x2000)
    elf_header(hdr, entry=ELF_CODE_VA, phoff=64, phnum=1, shoff=0, shnum=0, shstrndx=0)
    elf_phdr(hdr, 0, 1, 5, 0x1000, ELF_CODE_VA, 0x1000, 0x1000)
    hdr[0x1000:0x1006] = bytes([0x89, 0xF8, 0x83, 0xC0, 0x2A, 0xC3])
    with path.open("wb") as f:
        f.write(hdr)
        f.seek(CEILING_OVER_SIZE - 8)
        f.write(b"OVER512M")
        f.truncate(CEILING_OVER_SIZE)
    return {
        "file": path.name,
        "size": CEILING_OVER_SIZE,
        "sha256": None,  # Avoid hashing 512 MiB unnecessarily during generation/scoring
        "expect_error": True,
    }


def build_legacy_v4_project(path: Path, compact_elf_path: Path, compact_info: dict[str, Any]) -> dict[str, Any]:
    """Create a genuine SQLite schema v4 project with a committed note and rename edit."""
    if path.exists():
        path.unlink()
    data = compact_elf_path.read_bytes()
    manifest_obj = {
        "recipe": "revium/elf64-le-x86_64/load-map/1",
        "artifact": compact_info["sha256"],
        "size": len(data),
        "entry": compact_info["entry"],
        "loads": compact_info["loads"],
    }
    manifest_bytes = json.dumps(manifest_obj, separators=(",", ":")).encode("utf-8")
    snap_id = hashlib.sha256(b"revium.snapshot.v1\x00" + manifest_bytes).hexdigest()

    note_va = ELF_CODE_VA
    note_text = "legacy-v4-note"
    edit_record = json.dumps(
        {"va": ELF_CODE_VA, "action": {"rename": "legacy_v4_add"}},
        separators=(",", ":"),
    ).encode("utf-8")

    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            """
            PRAGMA application_id = 0x52564d31;
            PRAGMA user_version = 4;
            PRAGMA journal_mode = DELETE;
            PRAGMA foreign_keys = ON;

            CREATE TABLE artifact (
              digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
              bytes BLOB NOT NULL CHECK (length(bytes) BETWEEN 1 AND 67108864)
            ) STRICT;

            CREATE TABLE snapshot (
              id TEXT PRIMARY KEY CHECK (length(id) = 64),
              artifact TEXT NOT NULL REFERENCES artifact(digest),
              manifest BLOB NOT NULL CHECK (length(manifest) BETWEEN 1 AND 262144)
            ) STRICT;

            CREATE TABLE event (
              revision INTEGER PRIMARY KEY,
              snapshot TEXT NOT NULL REFERENCES snapshot(id),
              va BLOB,
              note TEXT,
              CHECK ((va IS NULL AND note IS NULL) OR
                     (va IS NOT NULL AND length(va) = 8 AND note IS NOT NULL AND
                      length(CAST(note AS BLOB)) BETWEEN 1 AND 4096))
            ) STRICT;
            CREATE INDEX notes_by_snapshot ON event(snapshot, revision) WHERE note IS NOT NULL;
            CREATE INDEX imports ON event(revision) WHERE note IS NULL;

            CREATE TABLE edit (
              snapshot TEXT NOT NULL REFERENCES snapshot(id),
              revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4096),
              record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 4096),
              PRIMARY KEY(snapshot, revision)
            ) STRICT;
            """
        )
        con.execute("INSERT INTO artifact VALUES (?, ?)", (compact_info["sha256"], data))
        con.execute("INSERT INTO snapshot VALUES (?, ?, ?)", (snap_id, compact_info["sha256"], manifest_bytes))
        con.execute("INSERT INTO event(snapshot) VALUES (?)", (snap_id,))
        con.execute(
            "INSERT INTO event(snapshot, va, note) VALUES (?, ?, ?)",
            (snap_id, note_va.to_bytes(8, "big"), note_text),
        )
        con.execute("INSERT INTO edit(snapshot, revision, record) VALUES (?, ?, ?)", (snap_id, 1, edit_record))
        con.commit()
    finally:
        con.close()

    return {
        "file": path.name,
        "schema_version": 4,
        "snapshot_id": snap_id,
        "note_va": note_va,
        "note_text": note_text,
        "rename_label": "legacy_v4_add",
        "sha256": streaming_sha256(path),
    }


def build_future_v99_project(path: Path, src_v4: Path) -> dict[str, Any]:
    """Copy a v4 project and stamp unsupported future PRAGMA user_version = 99."""
    data = bytearray(src_v4.read_bytes())
    # SQLite DB header user_version is big-endian u32 at byte offset 60..64.
    struct.pack_into(">I", data, 60, 99)
    path.write_bytes(data)
    return {
        "file": path.name,
        "schema_version": 99,
        "sha256": streaming_sha256(path),
    }


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)

    # Group 1: large_elf_sparse (72 MiB) + modified variant
    large_rodata = LARGE_SIZE - 0x4000
    large_elf = write_elf_image(
        out_dir / "large_elf_sparse",
        add_imm=ELF_ADD_CONST_IMM_BASE,
        total_size=LARGE_SIZE,
        rodata_size=large_rodata,
        meta_off=0x2000 + large_rodata,
        meta_va=0x402000 + large_rodata,
        sh_page_off=0x3000 + large_rodata,
    )
    large_elf_mod = write_elf_image(
        out_dir / "large_elf_sparse_modified",
        add_imm=ELF_ADD_CONST_IMM_LARGE_MOD,
        total_size=LARGE_SIZE,
        rodata_size=large_rodata,
        meta_off=0x2000 + large_rodata,
        meta_va=0x402000 + large_rodata,
        sh_page_off=0x3000 + large_rodata,
    )

    # Group 2: large_pe_sparse (72 MiB)
    large_pe = build_pe_large_sparse(out_dir / "large_pe_sparse.exe")

    # Group 3: compact_elf_cache (~20 KiB) + modified variant
    compact_total = 0x5000
    compact_rodata = 0x1000
    compact_elf = write_elf_image(
        out_dir / "compact_elf_cache",
        add_imm=ELF_ADD_CONST_IMM_BASE,
        total_size=compact_total,
        rodata_size=compact_rodata,
        meta_off=0x2000 + compact_rodata,
        meta_va=0x402000 + compact_rodata,
        sh_page_off=0x3000 + compact_rodata,
    )
    compact_elf_mod = write_elf_image(
        out_dir / "compact_elf_cache_modified",
        add_imm=ELF_ADD_CONST_IMM_COMPACT_MOD,
        total_size=compact_total,
        rodata_size=compact_rodata,
        meta_off=0x2000 + compact_rodata,
        meta_va=0x402000 + compact_rodata,
        sh_page_off=0x3000 + compact_rodata,
    )

    # Group 4: corrupt_large_bounds (negative controls)
    corrupt_trunc = build_corrupt_truncated_segment(out_dir / "corrupt_truncated_segment")
    corrupt_shnum = build_corrupt_huge_shnum(out_dir / "corrupt_huge_shnum")
    corrupt_over = build_corrupt_over_512mib(out_dir / "corrupt_over_512mib")

    # Group 5: legacy v4 + unsupported future v99 SQLite projects
    legacy_v4 = build_legacy_v4_project(
        out_dir / "legacy_v4.revium",
        out_dir / "compact_elf_cache",
        compact_elf,
    )
    future_v99 = build_future_v99_project(
        out_dir / "future_v99.revium",
        out_dir / "legacy_v4.revium",
    )

    return {
        "suite": "r4.18.3",
        "large_size_bytes": LARGE_SIZE,
        "ceiling_over_size_bytes": CEILING_OVER_SIZE,
        "schema_v5_expected": {
            "user_version": 5,
            "analysis_cache_columns": [
                "input_sha256",
                "debug_sha256",
                "recipe_hash",
                "analysis_version",
                "schema_version",
                "query_kind",
                "scope",
                "flags_hash",
                "payload",
                "payload_sha256",
                "last_used",
            ],
        },
        "budgets": {
            "large_info_max_rss_mib": 256.0,
            "large_query_max_rss_mib": 256.0,
            "large_import_max_rss_mib": 512.0,
            "corrupt_over_ceiling_max_rss_mib": 128.0,
        },
        "groups": {
            "large_elf_sparse": {
                "base": large_elf,
                "modified": large_elf_mod,
            },
            "large_pe_sparse": {
                "base": large_pe,
            },
            "compact_elf_cache": {
                "base": compact_elf,
                "modified": compact_elf_mod,
            },
            "corrupt_large_bounds": {
                "truncated_segment": corrupt_trunc,
                "huge_shnum": corrupt_shnum,
                "over_512mib": corrupt_over,
            },
            "legacy_v4_upgrade": {
                "legacy_v4": legacy_v4,
                "future_v99": future_v99,
            },
        },
        "real_world": {
            "lua": {
                "binary": "lua",
                "explain_start": 0x40A2D0,
            },
            "minigzip": {
                "binary": "minigzip",
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.3 fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")
    print(f"Generated R4.18.3 fixtures in {args.out_dir}")
    for group_name, entries in ref["groups"].items():
        sizes = ", ".join(
            f"{k}={v.get('size', v.get('schema_version'))}"
            for k, v in entries.items()
        )
        print(f"  {group_name}: {sizes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
