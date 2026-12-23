#!/usr/bin/env python3
"""Deterministic generator for 7 passive x86-64 R4.18.2 control fixture groups.

Generates valid ELF64 and PE32+ binaries (never executed) and paired debug
files (DWARF v5 ELF twins, .gnu_debuglink twins, minimal MSF v7.00 PDB twins)
exercising:
1. elf_plt_got_imports: .dynsym/.dynstr/.dynamic/.rela.plt/.rela.dyn/.plt.sec
2. elf_buildid_pair: GNU Build-ID + .symtab + DWARF v5 subprograms + conflict
3. elf_debuglink_pair: .gnu_debuglink CRC32 matching and mismatch rejection
4. elf_corrupt_reloc: corrupt .rela.plt isolated while keeping valid .symtab
5. pe_imports_relocs_exports.exe: PE32+ imports (by name + ordinal), basereloc, exports
6. pe_codeview_pdb_pair: CodeView RSDS + minimal MSF v7.00 PDB GUID+Age match/mismatch
7. pe_corrupt_imports.exe: corrupt import directory isolated while keeping exports

Optionally writes withheld ground truth to `evaluation/r4182/reference.json`
when `--write-reference` is supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4182-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4182/reference.json")

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400
PE_RDATA_RVA = 0x2000
PE_DATA_RVA = 0x3000
PE_RELOC_RVA = 0x4000

# ELF constants
ET_EXEC = 2
EM_X86_64 = 62
EV_CURRENT = 1
PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PF_X = 1
PF_W = 2
PF_R = 4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_DYNSYM = 11

SHF_WRITE = 1
SHF_ALLOC = 2
SHF_EXECINSTR = 4
SHF_STRINGS = 0x20

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_PLTREL = 20
DT_JMPREL = 23

R_X86_64_COPY = 5
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7

STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_IAT = 12
IMAGE_DEBUG_TYPE_CODEVIEW = 2
IMAGE_REL_BASED_DIR64 = 10
IMAGE_ORDINAL_FLAG64 = 0x8000_0000_0000_0000

IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_DISCARDABLE = 0x0200_0000
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000
IMAGE_SCN_MEM_WRITE = 0x8000_0000


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


def elf_phdr(
    buf: bytearray,
    index: int,
    p_type: int,
    p_flags: int,
    p_offset: int,
    p_vaddr: int,
    p_filesz: int,
    p_memsz: int,
    p_align: int = 0x1000,
) -> None:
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
    sh_link: int,
    sh_info: int,
    sh_addralign: int,
    sh_entsize: int,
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


def pack_strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\0")
    offsets: dict[str, int] = {}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode("ascii") + b"\0")
    return bytes(out), offsets


def call_rel32(from_va: int, target_va: int) -> bytes:
    rel = target_va - (from_va + 5)
    return b"\xe8" + struct.pack("<i", rel)


def call_rip_mem(from_va: int, slot_va: int) -> bytes:
    # ff 15 <disp32> (6 bytes)
    disp = slot_va - (from_va + 6)
    return b"\xff\x15" + struct.pack("<i", disp)


def mov_rax_rip_mem(from_va: int, slot_va: int) -> bytes:
    # 48 8b 05 <disp32> (7 bytes)
    disp = slot_va - (from_va + 7)
    return b"\x48\x8b\x05" + struct.pack("<i", disp)


def cet_plt_thunk(thunk_va: int, slot_va: int) -> bytes:
    # Matching gcc 13 .plt.sec: endbr64; jmp qword ptr [rip+disp32]; nop dword ptr [rax+rax+0]
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


def build_gnu_build_id_note(build_id: bytes) -> bytes:
    # namesz=4 ("GNU\0"), descsz=len(build_id), type=3 (NT_GNU_BUILD_ID)
    assert len(build_id) % 4 == 0
    return struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id


def build_dwarf5_subprograms(
    cu_name: str,
    cu_low_pc: int,
    cu_high_size: int,
    subprograms: list[tuple[str, int, int]],
) -> tuple[bytes, bytes, bytes]:
    """Build minimal valid DWARF v5 (.debug_info, .debug_abbrev, .debug_str)."""
    names = [cu_name] + [n for n, _, _ in subprograms]
    debug_str, str_off = pack_strtab(names)

    # .debug_abbrev
    abbrev = bytearray()
    # Abbrev 1: DW_TAG_compile_unit (0x11), DW_CHILDREN_yes (1)
    abbrev.extend(bytes([1, 0x11, 1]))
    abbrev.extend(bytes([0x03, 0x0E]))  # DW_AT_name, DW_FORM_strp
    abbrev.extend(bytes([0x11, 0x01]))  # DW_AT_low_pc, DW_FORM_addr
    abbrev.extend(bytes([0x12, 0x06]))  # DW_AT_high_pc, DW_FORM_data4
    abbrev.extend(bytes([0, 0]))
    # Abbrev 2: DW_TAG_subprogram (0x2e), DW_CHILDREN_no (0)
    abbrev.extend(bytes([2, 0x2E, 0]))
    abbrev.extend(bytes([0x03, 0x0E]))  # DW_AT_name, DW_FORM_strp
    abbrev.extend(bytes([0x11, 0x01]))  # DW_AT_low_pc, DW_FORM_addr
    abbrev.extend(bytes([0x12, 0x06]))  # DW_AT_high_pc, DW_FORM_data4
    abbrev.extend(bytes([0, 0]))
    abbrev.append(0)  # end of abbrev table

    # .debug_info (DWARF v5 CU header: len:u32, ver:u16=5, unit_type:u8=1, addr_size:u8=8, abbrev_off:u32=0)
    body = bytearray()
    body.extend(struct.pack("<HBBI", 5, 0x01, 8, 0))
    # CU DIE
    body.append(1)
    body.extend(struct.pack("<IQI", str_off[cu_name], cu_low_pc, cu_high_size))
    # Subprogram DIEs
    for name, low_pc, size in subprograms:
        body.append(2)
        body.extend(struct.pack("<IQI", str_off[name], low_pc, size))
    body.append(0)  # end of CU children

    debug_info = struct.pack("<I", len(body)) + bytes(body)
    return debug_info, bytes(abbrev), debug_str


# ---------------------------------------------------------------------------
# Fixture 1: elf_plt_got_imports
# ---------------------------------------------------------------------------

def gen_elf_plt_got_imports() -> tuple[bytes, dict[str, Any]]:
    # Page layout:
    # 0x0000: ELF header + 3 PT_LOAD phdrs
    # 0x1000 (PF_R):     .dynsym, .dynstr, .rela.dyn, .rela.plt
    # 0x2000 (PF_R|X):   .plt.sec (3 CET thunks), .text (_start)
    # 0x3000 (PF_R|W):   .dynamic, .got, .got.plt, .data (stdout copy slot)
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    rx_file, rx_va = 0x2000, ELF_BASE_VA + 0x2000
    rw_file, rw_va = 0x3000, ELF_BASE_VA + 0x3000

    plt_sec_va = rx_va
    text_va = rx_va + 0x100

    dynamic_va = rw_va
    got_va = rw_va + 0x100        # __libc_start_main GLOB_DAT
    got_plt_va = rw_va + 0x120    # 3 reserved + 3 JUMP_SLOT
    stdout_va = rw_va + 0x160     # stdout COPY

    libc_start_slot = got_va
    free_slot = got_plt_va + 24
    calloc_slot = got_plt_va + 32
    sqrt_slot = got_plt_va + 40

    free_thunk = plt_sec_va + 0
    calloc_thunk = plt_sec_va + 16
    sqrt_thunk = plt_sec_va + 32

    plt_sec = (
        cet_plt_thunk(free_thunk, free_slot)
        + cet_plt_thunk(calloc_thunk, calloc_slot)
        + cet_plt_thunk(sqrt_thunk, sqrt_slot)
    )

    text = bytearray()
    libc_call_va = text_va + len(text)
    text.extend(call_rip_mem(libc_call_va, libc_start_slot))
    free_call_va = text_va + len(text)
    text.extend(call_rel32(free_call_va, free_thunk))
    calloc_call_va = text_va + len(text)
    text.extend(call_rel32(calloc_call_va, calloc_thunk))
    sqrt_call_va = text_va + len(text)
    text.extend(call_rel32(sqrt_call_va, sqrt_thunk))
    stdout_load_va = text_va + len(text)
    text.extend(mov_rax_rip_mem(stdout_load_va, stdout_va))
    unresolved_call_va = text_va + len(text)
    text.extend(b"\xff\xd0")  # call rax (unresolved)
    text.extend(b"\xc3")      # ret

    # .dynstr & .dynsym
    dyn_names = ["libc.so.6", "libm.so.6", "__libc_start_main", "free", "calloc", "sqrt", "stdout"]
    dynstr, dstr_off = pack_strtab(dyn_names)
    # sym 0: NULL
    # sym 1: __libc_start_main (STB_GLOBAL|STT_FUNC, SHN_UNDEF)
    # sym 2: free
    # sym 3: calloc
    # sym 4: sqrt
    # sym 5: stdout (STB_GLOBAL|STT_OBJECT, SHN_UNDEF)
    dynsym_entries = [b"\0" * 24]
    sym_specs = [
        ("__libc_start_main", (STB_GLOBAL << 4) | STT_FUNC),
        ("free", (STB_GLOBAL << 4) | STT_FUNC),
        ("calloc", (STB_GLOBAL << 4) | STT_FUNC),
        ("sqrt", (STB_GLOBAL << 4) | STT_FUNC),
        ("stdout", (STB_GLOBAL << 4) | STT_OBJECT),
    ]
    for sname, sinfo in sym_specs:
        dynsym_entries.append(struct.pack("<IBBHQQ", dstr_off[sname], sinfo, 0, 0, 0, 0))
    dynsym = b"".join(dynsym_entries)

    # .rela.dyn: 1 GLOB_DAT (__libc_start_main) + 1 COPY (stdout)
    rela_dyn = (
        struct.pack("<QQq", libc_start_slot, (1 << 32) | R_X86_64_GLOB_DAT, 0)
        + struct.pack("<QQq", stdout_va, (5 << 32) | R_X86_64_COPY, 0)
    )
    # .rela.plt: 3 JUMP_SLOT (free, calloc, sqrt)
    rela_plt = (
        struct.pack("<QQq", free_slot, (2 << 32) | R_X86_64_JUMP_SLOT, 0)
        + struct.pack("<QQq", calloc_slot, (3 << 32) | R_X86_64_JUMP_SLOT, 0)
        + struct.pack("<QQq", sqrt_slot, (4 << 32) | R_X86_64_JUMP_SLOT, 0)
    )

    ro_blob = bytearray()
    dynsym_off_in_ro = 0
    ro_blob.extend(dynsym)
    dynstr_off_in_ro = len(ro_blob)
    ro_blob.extend(dynstr)
    pad = align_up(len(ro_blob), 8) - len(ro_blob)
    ro_blob.extend(b"\0" * pad)
    rela_dyn_off_in_ro = len(ro_blob)
    ro_blob.extend(rela_dyn)
    rela_plt_off_in_ro = len(ro_blob)
    ro_blob.extend(rela_plt)

    dynsym_va = ro_va + dynsym_off_in_ro
    dynstr_va = ro_va + dynstr_off_in_ro
    rela_dyn_va = ro_va + rela_dyn_off_in_ro
    rela_plt_va = ro_va + rela_plt_off_in_ro

    # .dynamic entries
    dyn_entries = [
        (DT_NEEDED, dstr_off["libc.so.6"]),
        (DT_NEEDED, dstr_off["libm.so.6"]),
        (DT_STRTAB, dynstr_va),
        (DT_STRSZ, len(dynstr)),
        (DT_SYMTAB, dynsym_va),
        (DT_SYMENT, 24),
        (DT_RELA, rela_dyn_va),
        (DT_RELASZ, len(rela_dyn)),
        (DT_RELAENT, 24),
        (DT_JMPREL, rela_plt_va),
        (DT_PLTRELSZ, len(rela_plt)),
        (DT_PLTREL, 7),
        (DT_PLTGOT, got_plt_va),
        (DT_NULL, 0),
    ]
    dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    rw_blob = bytearray(0x180)
    rw_blob[0 : len(dynamic_bytes)] = dynamic_bytes

    sec_names = [
        ".dynsym", ".dynstr", ".rela.dyn", ".rela.plt",
        ".plt.sec", ".text", ".dynamic", ".got", ".got.plt", ".data", ".shstrtab",
    ]
    shstr, sh_off_map = pack_strtab(sec_names)
    shstr_file = rw_file + len(rw_blob)
    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = 12  # NULL + 11 sections
    total = shoff + shnum * 64

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, text_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 4, 64, shnum, 11)

    elf_phdr(buf, 0, PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob))
    elf_phdr(buf, 1, PT_LOAD, PF_R | PF_X, rx_file, rx_va, 0x100 + len(text), 0x100 + len(text))
    elf_phdr(buf, 2, PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_blob), len(rw_blob))
    elf_phdr(buf, 3, PT_DYNAMIC, PF_R | PF_W, rw_file, dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8)

    buf[ro_file : ro_file + len(ro_blob)] = ro_blob
    buf[rx_file : rx_file + len(plt_sec)] = plt_sec
    buf[rx_file + 0x100 : rx_file + 0x100 + len(text)] = text
    buf[rw_file : rw_file + len(rw_blob)] = rw_blob
    buf[shstr_file : shstr_file + len(shstr)] = shstr

    # 1: .dynsym (link=2 .dynstr, info=1)
    elf_shdr(buf, shoff, 1, sh_off_map[".dynsym"], SHT_DYNSYM, SHF_ALLOC, dynsym_va, ro_file + dynsym_off_in_ro, len(dynsym), 2, 1, 8, 24)
    # 2: .dynstr
    elf_shdr(buf, shoff, 2, sh_off_map[".dynstr"], SHT_STRTAB, SHF_ALLOC, dynstr_va, ro_file + dynstr_off_in_ro, len(dynstr), 0, 0, 1, 0)
    # 3: .rela.dyn (link=1 .dynsym)
    elf_shdr(buf, shoff, 3, sh_off_map[".rela.dyn"], SHT_RELA, SHF_ALLOC, rela_dyn_va, ro_file + rela_dyn_off_in_ro, len(rela_dyn), 1, 0, 8, 24)
    # 4: .rela.plt (link=1 .dynsym, info=9 .got.plt)
    elf_shdr(buf, shoff, 4, sh_off_map[".rela.plt"], SHT_RELA, SHF_ALLOC, rela_plt_va, ro_file + rela_plt_off_in_ro, len(rela_plt), 1, 9, 8, 24)
    # 5: .plt.sec
    elf_shdr(buf, shoff, 5, sh_off_map[".plt.sec"], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16)
    # 6: .text
    elf_shdr(buf, shoff, 6, sh_off_map[".text"], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + 0x100, len(text), 0, 0, 16, 0)
    # 7: .dynamic (link=2 .dynstr)
    elf_shdr(buf, shoff, 7, sh_off_map[".dynamic"], SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file, len(dynamic_bytes), 2, 0, 8, 16)
    # 8: .got
    elf_shdr(buf, shoff, 8, sh_off_map[".got"], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_va, rw_file + 0x100, 8, 0, 0, 8, 8)
    # 9: .got.plt
    elf_shdr(buf, shoff, 9, sh_off_map[".got.plt"], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + 0x120, 48, 0, 0, 8, 8)
    # 10: .data (stdout)
    elf_shdr(buf, shoff, 10, sh_off_map[".data"], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, stdout_va, rw_file + 0x160, 8, 0, 0, 8, 0)
    # 11: .shstrtab
    elf_shdr(buf, shoff, 11, sh_off_map[".shstrtab"], SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0)

    spec: dict[str, Any] = {
        "kind": "elf_plt_got_imports",
        "format": "ELF64",
        "entry": text_va,
        "expected_needed_libraries": ["libc.so.6", "libm.so.6"],
        "expected_debug_status": "none",
        "expected_imports": [
            {"name": "free", "slot_va": free_slot, "thunk_va": free_thunk, "reloc_kind": "R_X86_64_JUMP_SLOT"},
            {"name": "calloc", "slot_va": calloc_slot, "thunk_va": calloc_thunk, "reloc_kind": "R_X86_64_JUMP_SLOT"},
            {"name": "sqrt", "slot_va": sqrt_slot, "thunk_va": sqrt_thunk, "reloc_kind": "R_X86_64_JUMP_SLOT"},
        ],
        "expected_relocations_count": 5,
        "expected_relocations": [
            {"va": free_slot, "kind": "R_X86_64_JUMP_SLOT", "symbol": "free", "section": ".rela.plt"},
            {"va": calloc_slot, "kind": "R_X86_64_JUMP_SLOT", "symbol": "calloc", "section": ".rela.plt"},
            {"va": sqrt_slot, "kind": "R_X86_64_JUMP_SLOT", "symbol": "sqrt", "section": ".rela.plt"},
            {"va": libc_start_slot, "kind": "R_X86_64_GLOB_DAT", "symbol": "__libc_start_main", "section": ".rela.dyn"},
            {"va": stdout_va, "kind": "R_X86_64_COPY", "symbol": "stdout", "section": ".rela.dyn"},
        ],
        "expected_import_calls": [
            {"from": libc_call_va, "via_slot": libc_start_slot, "via_thunk": None, "target_name": "__libc_start_main", "writable_slot": True},
            {"from": free_call_va, "via_slot": free_slot, "via_thunk": free_thunk, "target_name": "free", "writable_slot": True},
            {"from": calloc_call_va, "via_slot": calloc_slot, "via_thunk": calloc_thunk, "target_name": "calloc", "writable_slot": True},
            {"from": sqrt_call_va, "via_slot": sqrt_slot, "via_thunk": sqrt_thunk, "target_name": "sqrt", "writable_slot": True},
        ],
        "expected_reloc_data_refs": [
            {"from": stdout_load_va, "via_slot": stdout_va, "target_name": "stdout", "writable_slot": True},
        ],
        "expected_unresolved_from": [unresolved_call_va],
        "bidirectional_checks": [
            {"va": free_thunk, "min_incoming": 1, "expected_incoming_from": [free_call_va]},
            {"va": stdout_va, "min_incoming": 1, "expected_incoming_from": [stdout_load_va]},
        ],
    }
    return bytes(buf), spec


# ---------------------------------------------------------------------------
# Helpers for simple ELF64 fixtures (build-id, debuglink, corrupt reloc)
# ---------------------------------------------------------------------------

def build_simple_elf(
    code: bytes,
    entry_va: int,
    *,
    build_id: bytes | None = None,
    symtab: list[tuple[str, int, int]] | None = None,
    dwarf_subprograms: list[tuple[str, int, int]] | None = None,
    debuglink: bytes | None = None,
    corrupt_rela_plt: bool = False,
) -> bytes:
    code_file, code_va = 0x1000, ELF_BASE_VA + 0x1000
    note_bytes = build_gnu_build_id_note(build_id) if build_id is not None else b""

    # Place note right after code in the same PF_R|X segment or separate PF_R segment
    # Use separate PF_R page if note present for clean alignment
    cur_file = code_file + align_up(len(code), 0x1000)
    phdrs: list[tuple[int, int, int, int, int, int, int]] = [
        (PT_LOAD, PF_R | PF_X, code_file, code_va, len(code), len(code), 0x1000)
    ]

    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    # (name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize)
    blobs: list[tuple[int, bytes]] = [(code_file, code)]

    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, code_va, code_file, len(code), 0, 0, 16, 0))

    if note_bytes:
        note_file = cur_file
        note_va = ELF_BASE_VA + cur_file
        blobs.append((note_file, note_bytes))
        phdrs.append((PT_LOAD, PF_R, note_file, note_va, len(note_bytes), len(note_bytes), 0x1000))
        phdrs.append((PT_NOTE, PF_R, note_file, note_va, len(note_bytes), len(note_bytes), 4))
        sections.append((".note.gnu.build-id", SHT_NOTE, SHF_ALLOC, note_va, note_file, len(note_bytes), 0, 0, 4, 0))
        cur_file += align_up(len(note_bytes), 0x1000)

    if debuglink is not None:
        dl_file = cur_file
        blobs.append((dl_file, debuglink))
        sections.append((".gnu_debuglink", SHT_PROGBITS, 0, 0, dl_file, len(debuglink), 0, 0, 4, 0))
        cur_file += align_up(len(debuglink), 16)

    if corrupt_rela_plt:
        # Minimal valid .dynsym + .dynstr (1 null entry + 1 real entry) + corrupt .rela.plt (r_sym=9999)
        dynstr_b, _ = pack_strtab(["dummy"])
        dynsym_b = b"\0" * 24 + struct.pack("<IBBHQQ", 1, (STB_GLOBAL << 4) | STT_FUNC, 0, 0, 0, 0)
        # Corrupt entry: r_sym = 9999 (out of bounds for 2-entry .dynsym)
        rela_b = struct.pack("<QQq", code_va, (9999 << 32) | R_X86_64_JUMP_SLOT, 0)

        ro_file = cur_file
        ro_va = ELF_BASE_VA + cur_file
        dynsym_off = ro_file
        dynstr_off = align_up(dynsym_off + len(dynsym_b), 1)
        rela_off = align_up(dynstr_off + len(dynstr_b), 8)
        ro_size = (rela_off + len(rela_b)) - ro_file
        blobs.extend([(dynsym_off, dynsym_b), (dynstr_off, dynstr_b), (rela_off, rela_b)])
        phdrs.append((PT_LOAD, PF_R, ro_file, ro_va, ro_size, ro_size, 0x1000))
        dynsym_idx = len(sections) + 1
        dynstr_idx = len(sections) + 2
        sections.append((".dynsym", SHT_DYNSYM, SHF_ALLOC, ro_va, dynsym_off, len(dynsym_b), dynstr_idx, 1, 8, 24))
        sections.append((".dynstr", SHT_STRTAB, SHF_ALLOC, ro_va + (dynstr_off - ro_file), dynstr_off, len(dynstr_b), 0, 0, 1, 0))
        sections.append((".rela.plt", SHT_RELA, SHF_ALLOC, ro_va + (rela_off - ro_file), rela_off, len(rela_b), dynsym_idx, 0, 8, 24))
        cur_file = ro_file + align_up(ro_size, 0x1000)

    if dwarf_subprograms is not None:
        d_info, d_abbrev, d_str = build_dwarf5_subprograms(
            "pair.c", code_va, len(code), dwarf_subprograms
        )
        di_file = align_up(cur_file, 1)
        blobs.append((di_file, d_info))
        sections.append((".debug_info", SHT_PROGBITS, 0, 0, di_file, len(d_info), 0, 0, 1, 0))
        da_file = di_file + len(d_info)
        blobs.append((da_file, d_abbrev))
        sections.append((".debug_abbrev", SHT_PROGBITS, 0, 0, da_file, len(d_abbrev), 0, 0, 1, 0))
        ds_file = da_file + len(d_abbrev)
        blobs.append((ds_file, d_str))
        sections.append((".debug_str", SHT_PROGBITS, SHF_STRINGS, 0, ds_file, len(d_str), 0, 0, 1, 1))
        cur_file = align_up(ds_file + len(d_str), 8)

    if symtab is not None:
        str_b, str_map = pack_strtab([n for n, _, _ in symtab])
        sym_entries = [b"\0" * 24]
        for sname, sva, ssize in symtab:
            sym_entries.append(
                struct.pack("<IBBHQQ", str_map[sname], (STB_GLOBAL << 4) | STT_FUNC, 0, 1, sva, ssize)
            )
        sym_b = b"".join(sym_entries)
        sym_file = align_up(cur_file, 8)
        str_file = sym_file + len(sym_b)
        strtab_idx = len(sections) + 2  # +1 for NULL, +1 for .symtab
        blobs.extend([(sym_file, sym_b), (str_file, str_b)])
        sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(sym_b), strtab_idx, 1, 8, 24))
        sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(str_b), 0, 0, 1, 0))
        cur_file = str_file + len(str_b)

    sec_names = [s[0] for s in sections] + [".shstrtab"]
    shstr_b, sh_map = pack_strtab(sec_names)
    shstr_file = cur_file
    shstr_idx = len(sections) + 1
    blobs.append((shstr_file, shstr_b))
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr_b), 0, 0, 1, 0))

    shoff = align_up(shstr_file + len(shstr_b), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, len(phdrs), 64, shnum, shstr_idx)

    for i, ph in enumerate(phdrs):
        elf_phdr(buf, i, *ph)
    for off, blob in blobs:
        buf[off : off + len(blob)] = blob
    for i, (sname, stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize) in enumerate(sections, start=1):
        elf_shdr(buf, shoff, i, sh_map[sname], stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize)

    return bytes(buf)


# ---------------------------------------------------------------------------
# Fixture 2: elf_buildid_pair
# ---------------------------------------------------------------------------

def gen_elf_buildid_pair() -> tuple[dict[str, bytes], dict[str, Any]]:
    base_va = ELF_BASE_VA + 0x1000
    entry_va = base_va
    primary_va = base_va + 0x10
    helper_va = base_va + 0x20

    code = bytearray()
    code.extend(call_rel32(entry_va + len(code), primary_va))
    code.extend(call_rel32(entry_va + len(code), helper_va))
    code.extend(b"\xc3")
    code.extend(b"\x90" * (0x10 - len(code)))
    code.extend(b"\xb8\x01\x00\x00\x00\xc3" + b"\x90" * 10)  # symtab_primary_fn (16B)
    code.extend(b"\xb8\x02\x00\x00\x00\xc3" + b"\x90" * 10)  # helper_fn (16B)

    build_id = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4")
    wrong_bid = bytearray(build_id)
    wrong_bid[0] ^= 0x01

    syms = [
        ("entry_fn", entry_va, 16),
        ("symtab_primary_fn", primary_va, 16),
        ("helper_fn", helper_va, 16),
    ]
    dwarf_subs = [
        ("dwarf_alias_fn", primary_va, 16),  # deliberate conflict with symtab_primary_fn
        ("helper_fn", helper_va, 16),
    ]

    rich = build_simple_elf(bytes(code), entry_va, build_id=build_id, symtab=syms, dwarf_subprograms=dwarf_subs)
    stripped = build_simple_elf(bytes(code), entry_va, build_id=build_id)
    wrong = build_simple_elf(bytes(code), entry_va, build_id=bytes(wrong_bid), symtab=syms, dwarf_subprograms=dwarf_subs)

    files = {
        "elf_pair_stripped": stripped,
        "elf_pair_rich": rich,
        "elf_pair_wrong_buildid": wrong,
    }
    spec: dict[str, Any] = {
        "kind": "elf_buildid_pair",
        "format": "ELF64",
        "main_file": "elf_pair_stripped",
        "debug_match_file": "elf_pair_rich",
        "debug_mismatch_file": "elf_pair_wrong_buildid",
        "expected_build_id": build_id.hex(),
        "expected_symtab_symbols": [
            {"va": entry_va, "name": "entry_fn", "source": "elf_debug_symtab"},
            {"va": primary_va, "name": "symtab_primary_fn", "source": "elf_debug_symtab"},
            {"va": helper_va, "name": "helper_fn", "source": "elf_debug_symtab"},
        ],
        "expected_dwarf_symbols": [
            {"va": primary_va, "name": "dwarf_alias_fn", "source": "elf_dwarf_subprogram"},
            {"va": helper_va, "name": "helper_fn", "source": "elf_dwarf_subprogram"},
        ],
        "expected_conflicts": [
            {"va": primary_va, "names": ["symtab_primary_fn", "dwarf_alias_fn"]},
        ],
        "bidirectional_checks": [
            {"va": primary_va, "min_incoming": 1, "expected_incoming_from": [entry_va]},
            {"va": helper_va, "min_incoming": 1, "expected_incoming_from": [entry_va + 5]},
        ],
    }
    return files, spec


# ---------------------------------------------------------------------------
# Fixture 3: elf_debuglink_pair
# ---------------------------------------------------------------------------

def gen_elf_debuglink_pair() -> tuple[dict[str, bytes], dict[str, Any]]:
    base_va = ELF_BASE_VA + 0x1000
    entry_va = base_va
    worker_va = base_va + 0x10

    code = bytearray()
    code.extend(call_rel32(entry_va, worker_va))
    code.extend(b"\xc3")
    code.extend(b"\x90" * (0x10 - len(code)))
    code.extend(b"\xb8\x2a\x00\x00\x00\xc3" + b"\x90" * 10)  # crc_worker (16B)

    syms = [("crc_entry", entry_va, 16), ("crc_worker", worker_va, 16)]
    dbg = build_simple_elf(bytes(code), entry_va, symtab=syms)
    crc = zlib.crc32(dbg) & 0xFFFF_FFFF

    name_padded = b"elf_crc_debug\0"
    while len(name_padded) % 4 != 0:
        name_padded += b"\0"
    debuglink = name_padded + struct.pack("<I", crc)
    stripped = build_simple_elf(bytes(code), entry_va, debuglink=debuglink)

    # Flip 1 byte inside NOP padding of .text in elf_crc_debug so ELF stays valid but CRC mismatches
    bad_code = bytearray(code)
    bad_code[15] ^= 0x01  # NOP at offset 15 -> 0x91 (xchg eax, ecx), still valid x86-64
    bad_dbg = build_simple_elf(bytes(bad_code), entry_va, symtab=syms)
    assert (zlib.crc32(bad_dbg) & 0xFFFF_FFFF) != crc

    files = {
        "elf_crc_stripped": stripped,
        "elf_crc_debug": dbg,
        "elf_crc_bad": bad_dbg,
    }
    spec: dict[str, Any] = {
        "kind": "elf_debuglink_pair",
        "format": "ELF64",
        "main_file": "elf_crc_stripped",
        "debug_match_file": "elf_crc_debug",
        "debug_mismatch_file": "elf_crc_bad",
        "expected_debuglink": "elf_crc_debug",
        "expected_debuglink_crc32": crc,
        "expected_debug_symbols": [
            {"va": entry_va, "name": "crc_entry", "source": "elf_debug_symtab"},
            {"va": worker_va, "name": "crc_worker", "source": "elf_debug_symtab"},
        ],
    }
    return files, spec


# ---------------------------------------------------------------------------
# Fixture 4: elf_corrupt_reloc
# ---------------------------------------------------------------------------

def gen_elf_corrupt_reloc() -> tuple[bytes, dict[str, Any]]:
    base_va = ELF_BASE_VA + 0x1000
    code = b"\xb8\x00\x00\x00\x00\xc3" + b"\x90" * 10
    data = build_simple_elf(
        code,
        base_va,
        symtab=[("good_sym", base_va, 16)],
        corrupt_rela_plt=True,
    )
    spec: dict[str, Any] = {
        "kind": "elf_corrupt_reloc",
        "format": "ELF64",
        "entry": base_va,
        "expected_surviving_symbols": [{"va": base_va, "name": "good_sym", "source": "elf_symtab"}],
        "expected_imports_count": 0,
        "expected_relocations_count": 0,
        "expected_diagnostic_nonempty": True,
    }
    return data, spec


# ---------------------------------------------------------------------------
# PE32+ builder helpers
# ---------------------------------------------------------------------------

def build_pe_full(
    code: bytes,
    entry_rva: int = PE_TEXT_RVA,
    *,
    rdata: bytes = b"",
    data_sec: bytes = b"",
    reloc_sec: bytes = b"",
    directories: dict[int, tuple[int, int]] | None = None,
) -> bytes:
    """Build valid PE32+ AMD64 binary with .text and optional .rdata, .data, .reloc."""
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)

    secs: list[tuple[bytes, int, int, int, int, int, bytes]] = []
    # (name8, vsize, rva, raw_size, file_off, chars, payload)
    secs.append((b".text\0\0\0", text_vsize, PE_TEXT_RVA, text_raw, PE_TEXT_FILE, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, code))

    cur_file = PE_TEXT_FILE + text_raw
    max_end_rva = align_up(PE_TEXT_RVA + text_vsize, 0x1000)

    if rdata:
        rv = len(rdata)
        rr = align_up(rv, 0x200)
        secs.append((b".rdata\0\0", rv, PE_RDATA_RVA, rr, cur_file, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, rdata))
        cur_file += rr
        max_end_rva = max(max_end_rva, align_up(PE_RDATA_RVA + rv, 0x1000))

    if data_sec:
        dv = len(data_sec)
        dr = align_up(dv, 0x200)
        secs.append((b".data\0\0\0", dv, PE_DATA_RVA, dr, cur_file, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, data_sec))
        cur_file += dr
        max_end_rva = max(max_end_rva, align_up(PE_DATA_RVA + dv, 0x1000))

    if reloc_sec:
        lv = len(reloc_sec)
        lr = align_up(lv, 0x200)
        secs.append((b".reloc\0\0", lv, PE_RELOC_RVA, lr, cur_file, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE, reloc_sec))
        cur_file += lr
        max_end_rva = max(max_end_rva, align_up(PE_RELOC_RVA + lv, 0x1000))

    buf = bytearray(cur_file)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, len(secs))
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)  # SizeOfOptionalHeader=240, EXECUTABLE_IMAGE|LARGE_ADDRESS_AWARE
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    put32(buf, 0x9C, text_raw)
    put32(buf, 0xA8, entry_rva)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, max_end_rva)
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)  # CUI
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)

    if directories:
        for idx, (drva, dsz) in directories.items():
            assert 0 <= idx < 16
            put32(buf, 0x108 + idx * 8, drva)
            put32(buf, 0x10C + idx * 8, dsz)

    for i, (name8, vsize, rva, raw_size, file_off, chars, payload) in enumerate(secs):
        at = 0x188 + i * 40
        buf[at : at + 8] = name8
        struct.pack_into("<IIII", buf, at + 8, vsize, rva, raw_size, file_off)
        put32(buf, at + 36, chars)
        buf[file_off : file_off + len(payload)] = payload

    return bytes(buf)


def build_pe_export_dir(base_rva: int, dll_name: str, exports: list[tuple[str, int]]) -> bytes:
    n = len(exports)
    funcs_off = 40
    names_off = funcs_off + 4 * n
    ords_off = names_off + 4 * n
    strs_off = ords_off + 2 * n

    sbuf = bytearray(dll_name.encode("ascii") + b"\0")
    dll_rva = base_rva + strs_off
    name_rvas: list[int] = []
    for name, _ in exports:
        name_rvas.append(base_rva + strs_off + len(sbuf))
        sbuf.extend(name.encode("ascii") + b"\0")

    out = bytearray(strs_off + len(sbuf))
    struct.pack_into("<I", out, 12, dll_rva)
    struct.pack_into("<I", out, 16, 1)  # Base
    struct.pack_into("<I", out, 20, n)
    struct.pack_into("<I", out, 24, n)
    struct.pack_into("<I", out, 28, base_rva + funcs_off)
    struct.pack_into("<I", out, 32, base_rva + names_off)
    struct.pack_into("<I", out, 36, base_rva + ords_off)
    for i, (_, frva) in enumerate(exports):
        struct.pack_into("<I", out, funcs_off + 4 * i, frva)
        struct.pack_into("<I", out, names_off + 4 * i, name_rvas[i])
        struct.pack_into("<H", out, ords_off + 2 * i, i)
    out[strs_off:] = sbuf
    return bytes(out)


# ---------------------------------------------------------------------------
# Fixture 5: pe_imports_relocs_exports.exe
# ---------------------------------------------------------------------------

def gen_pe_imports_relocs_exports() -> tuple[bytes, dict[str, Any]]:
    entry_rva = PE_TEXT_RVA
    helper_rva = PE_TEXT_RVA + 0x20
    entry_va = PE_IMAGE_BASE + entry_rva
    helper_va = PE_IMAGE_BASE + helper_rva

    # Writable .data holds IAT (at PE_DATA_RVA) + 2 DIR64 pointer cells (at PE_DATA_RVA + 0x40)
    # KERNEL32.dll IAT: [HeapAlloc, HeapFree, ordinal #42, 0] (32 bytes at +0x00)
    # ucrtbase.dll IAT: [malloc, 0] (16 bytes at +0x20)
    iat_k32_rva = PE_DATA_RVA + 0x00
    iat_ucrt_rva = PE_DATA_RVA + 0x20
    heap_alloc_slot = PE_IMAGE_BASE + iat_k32_rva + 0
    heap_free_slot = PE_IMAGE_BASE + iat_k32_rva + 8
    ord42_slot = PE_IMAGE_BASE + iat_k32_rva + 16
    malloc_slot = PE_IMAGE_BASE + iat_ucrt_rva + 0

    ptr0_rva = PE_DATA_RVA + 0x40
    ptr1_rva = PE_DATA_RVA + 0x48

    # Code
    code = bytearray()
    c_heap_va = entry_va + len(code)
    code.extend(call_rip_mem(c_heap_va, heap_alloc_slot))
    c_malloc_va = entry_va + len(code)
    code.extend(call_rip_mem(c_malloc_va, malloc_slot))
    c_helper_va = entry_va + len(code)
    code.extend(call_rel32(c_helper_va, helper_va))
    c_unres_va = entry_va + len(code)
    code.extend(b"\xff\xd0")  # call rax (unresolved)
    code.extend(b"\xc3")
    code.extend(b"\x90" * (0x20 - len(code)))
    code.extend(b"\xb8\x2a\x00\x00\x00\xc3" + b"\x90" * 10)  # pe_helper_export

    # .rdata: Import Dir + ILTs + Hint/Name + DLL names + Export Dir
    rdata = bytearray()
    imp_desc_off = 0
    rdata.extend(b"\0" * (20 * 3))  # 2 descriptors + null terminator

    def add_bytes(b: bytes, align: int = 2) -> int:
        pad = align_up(len(rdata), align) - len(rdata)
        rdata.extend(b"\0" * pad)
        off = len(rdata)
        rdata.extend(b)
        return PE_RDATA_RVA + off

    hn_heap_alloc = add_bytes(b"\x00\x00HeapAlloc\0", 2)
    hn_heap_free = add_bytes(b"\x00\x00HeapFree\0", 2)
    hn_malloc = add_bytes(b"\x00\x00malloc\0", 2)
    dll_k32_rva = add_bytes(b"KERNEL32.dll\0", 1)
    dll_ucrt_rva = add_bytes(b"ucrtbase.dll\0", 1)

    ilt_k32_vals = [hn_heap_alloc, hn_heap_free, IMAGE_ORDINAL_FLAG64 | 42, 0]
    ilt_ucrt_vals = [hn_malloc, 0]
    ilt_k32_rva = add_bytes(b"".join(struct.pack("<Q", v) for v in ilt_k32_vals), 8)
    ilt_ucrt_rva = add_bytes(b"".join(struct.pack("<Q", v) for v in ilt_ucrt_vals), 8)

    struct.pack_into("<IIIII", rdata, imp_desc_off + 0, ilt_k32_rva, 0, 0, dll_k32_rva, iat_k32_rva)
    struct.pack_into("<IIIII", rdata, imp_desc_off + 20, ilt_ucrt_rva, 0, 0, dll_ucrt_rva, iat_ucrt_rva)

    exp_off = align_up(len(rdata), 4)
    rdata.extend(b"\0" * (exp_off - len(rdata)))
    exp_rva = PE_RDATA_RVA + exp_off
    exp_bytes = build_pe_export_dir(
        exp_rva,
        "pe_imports_relocs_exports.exe",
        [("pe_entry_export", entry_rva), ("pe_helper_export", helper_rva)],
    )
    rdata.extend(exp_bytes)

    # .data: IAT + 2 DIR64 pointers
    data_sec = bytearray(0x50)
    struct.pack_into("<4Q", data_sec, 0x00, *ilt_k32_vals)
    struct.pack_into("<2Q", data_sec, 0x20, *ilt_ucrt_vals)
    struct.pack_into("<QQ", data_sec, 0x40, entry_va, helper_va)

    # .reloc: 1 block covering page PE_DATA_RVA with 2 DIR64 entries
    reloc_entries = [
        (IMAGE_REL_BASED_DIR64 << 12) | 0x40,
        (IMAGE_REL_BASED_DIR64 << 12) | 0x48,
    ]
    reloc_sec = struct.pack("<IIHH", PE_DATA_RVA, 12, *reloc_entries)

    pe_bytes = build_pe_full(
        bytes(code),
        entry_rva=entry_rva,
        rdata=bytes(rdata),
        data_sec=bytes(data_sec),
        reloc_sec=reloc_sec,
        directories={
            IMAGE_DIRECTORY_ENTRY_EXPORT: (exp_rva, len(exp_bytes)),
            IMAGE_DIRECTORY_ENTRY_IMPORT: (PE_RDATA_RVA + imp_desc_off, 60),
            IMAGE_DIRECTORY_ENTRY_BASERELOC: (PE_RELOC_RVA, len(reloc_sec)),
            IMAGE_DIRECTORY_ENTRY_IAT: (PE_DATA_RVA, 0x30),
        },
    )

    spec: dict[str, Any] = {
        "kind": "pe_imports_relocs_exports",
        "format": "PE32+",
        "entry": entry_va,
        "expected_debug_status": "none",
        "expected_needed_libraries": ["KERNEL32.dll", "ucrtbase.dll"],
        "expected_exports": [
            {"va": entry_va, "name": "pe_entry_export", "source": "pe_export"},
            {"va": helper_va, "name": "pe_helper_export", "source": "pe_export"},
        ],
        "expected_imports": [
            {"library": "KERNEL32.dll", "name": "HeapAlloc", "ordinal": None, "slot_va": heap_alloc_slot},
            {"library": "KERNEL32.dll", "name": "HeapFree", "ordinal": None, "slot_va": heap_free_slot},
            {"library": "KERNEL32.dll", "name": None, "ordinal": 42, "slot_va": ord42_slot},
            {"library": "ucrtbase.dll", "name": "malloc", "ordinal": None, "slot_va": malloc_slot},
        ],
        "expected_relocations_count": 2,
        "expected_relocations": [
            {"va": PE_IMAGE_BASE + ptr0_rva, "kind": "IMAGE_REL_BASED_DIR64"},
            {"va": PE_IMAGE_BASE + ptr1_rva, "kind": "IMAGE_REL_BASED_DIR64"},
        ],
        "expected_import_calls": [
            {"from": c_heap_va, "via_slot": heap_alloc_slot, "target_name": "HeapAlloc", "target_library": "KERNEL32.dll", "writable_slot": True},
            {"from": c_malloc_va, "via_slot": malloc_slot, "target_name": "malloc", "target_library": "ucrtbase.dll", "writable_slot": True},
        ],
        "expected_direct_calls": [
            {"from": c_helper_va, "to": helper_va},
        ],
        "expected_unresolved_from": [c_unres_va],
        "bidirectional_checks": [
            {"va": helper_va, "min_incoming": 1, "expected_incoming_from": [c_helper_va]},
            {"va": heap_alloc_slot, "min_incoming": 1, "expected_incoming_from": [c_heap_va]},
        ],
    }
    return pe_bytes, spec


# ---------------------------------------------------------------------------
# Minimal MSF v7.00 PDB builder
# ---------------------------------------------------------------------------

def _cv_s_pub32(segment: int, offset: int, name: str, flags: int = 2) -> bytes:
    payload = bytearray(struct.pack("<HIIH", 0x110E, flags, offset, segment))
    payload.extend(name.encode("ascii") + b"\0")
    while (2 + len(payload)) % 4 != 0:
        payload.append(0)
    return struct.pack("<H", len(payload)) + bytes(payload)


def build_minimal_pdb(guid_bytes: bytes, age: int, publics: list[tuple[int, int, str]]) -> bytes:
    """Build a minimal valid MSF v7.00 PDB with PDBI (stream 1), DBI (stream 3), SymRec (stream 4)."""
    assert len(guid_bytes) == 16
    block_size = 4096

    # Stream 1: PDB Info Stream
    s1 = bytearray(struct.pack("<III", 20000404, 0x12345678, age))
    s1.extend(guid_bytes)
    # Minimal empty named-stream map
    s1.extend(struct.pack("<IIIIII", 0, 0, 1, 0, 0, 0))

    # Stream 2: minimal TPI v8 header (56 bytes, empty)
    s2 = struct.pack("<IIIIII", 20040203, 56, 0x1000, 0x1000, 0, 0xFFFF) + b"\0" * 32

    # Stream 3: DBI header (64 bytes), SymRecordStream = 4
    s3 = struct.pack(
        "<iIIHHHHHHIIIIIIIIHHI",
        -1,         # 0: VersionSignature
        19990903,   # 4: VersionHeader (V70)
        age,        # 8: Age (u32)
        0xFFFF,     # 12: GlobalStreamIndex
        0,          # 14: BuildNumber
        0xFFFF,     # 16: PublicStreamIndex
        0,          # 18: PdbDllVersion
        4,          # 20: SymRecordStream (stream 4!)
        0,          # 22: PdbDllRbld
        0, 0, 0, 0, 0, 0, 0, 0,  # 24..56: substream sizes
        0,          # 56: Flags
        IMAGE_FILE_MACHINE_AMD64,  # 58: Machine
        0,          # 60: Padding
    )
    assert len(s3) == 64

    # Stream 4: Symbol records (S_PUB32)
    s4 = b"".join(_cv_s_pub32(seg, off, name) for seg, off, name in publics)

    # Block layout:
    # 0: SuperBlock
    # 1: FPM1
    # 2: FPM2
    # 3: Stream Directory
    # 4: Block Map (points to [3])
    # 5: Stream 1 (PDBI)
    # 6: Stream 2 (TPI)
    # 7: Stream 3 (DBI)
    # 8: Stream 4 (SymRec)
    num_blocks = 9
    assert max(len(s1), len(s2), len(s3), len(s4)) <= block_size

    stream_dir = struct.pack(
        "<I5I4I",
        5,                          # NumStreams
        0, len(s1), len(s2), len(s3), len(s4),
        5, 6, 7, 8,                 # block indices for streams 1..4
    )

    out = bytearray(num_blocks * block_size)
    # SuperBlock
    magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
    assert len(magic) == 32
    out[0:32] = magic
    struct.pack_into("<IIIIII", out, 32, block_size, 1, num_blocks, len(stream_dir), 0, 4)

    # FPMs: mark all blocks free (0xFF), block 0..8 allocated in FPM1
    out[1 * block_size : 2 * block_size] = b"\xff" * block_size
    out[2 * block_size : 3 * block_size] = b"\xff" * block_size
    out[1 * block_size + 0] = 0x00
    out[1 * block_size + 1] = 0xFE

    # Stream directory (block 3)
    out[3 * block_size : 3 * block_size + len(stream_dir)] = stream_dir
    # Block map (block 4) -> [3]
    struct.pack_into("<I", out, 4 * block_size, 3)
    # Streams 1..4
    out[5 * block_size : 5 * block_size + len(s1)] = s1
    out[6 * block_size : 6 * block_size + len(s2)] = s2
    out[7 * block_size : 7 * block_size + len(s3)] = s3
    out[8 * block_size : 8 * block_size + len(s4)] = s4
    return bytes(out)


# ---------------------------------------------------------------------------
# Fixture 6: pe_codeview_pdb_pair
# ---------------------------------------------------------------------------

def gen_pe_codeview_pdb_pair() -> tuple[dict[str, bytes], dict[str, Any]]:
    entry_rva = PE_TEXT_RVA
    helper_rva = PE_TEXT_RVA + 0x10
    entry_va = PE_IMAGE_BASE + entry_rva
    helper_va = PE_IMAGE_BASE + helper_rva

    code = bytearray()
    code.extend(call_rel32(entry_va, helper_va))
    code.extend(b"\xc3")
    code.extend(b"\x90" * (0x10 - len(code)))
    code.extend(b"\xb8\x07\x00\x00\x00\xc3" + b"\x90" * 10)

    guid_str = "01020304-0506-0708-090a-0b0c0d0e0f10"
    guid_bytes = struct.pack("<IHH8s", 0x01020304, 0x0506, 0x0708, bytes.fromhex("090a0b0c0d0e0f10"))
    wrong_guid = bytearray(guid_bytes)
    wrong_guid[0] ^= 0x01
    age = 2
    pdb_path = "C:\\never_auto_open\\secret.pdb"
    rsds = b"RSDS" + guid_bytes + struct.pack("<I", age) + pdb_path.encode("ascii") + b"\0"

    # .rdata: Export dir (at +0x00), Debug dir (at +0x80), RSDS (at +0xA0)
    rdata = bytearray()
    exp_bytes = build_pe_export_dir(PE_RDATA_RVA, "pe_pdb_main.exe", [("exported_alias", helper_rva)])
    rdata.extend(exp_bytes)
    rdata.extend(b"\0" * (0x80 - len(rdata)))
    dbg_dir_off = 0x80
    rsds_off = 0xA0
    rsds_rva = PE_RDATA_RVA + rsds_off
    rdata_file = PE_TEXT_FILE + align_up(max(len(code), 0x200), 0x200)
    rsds_file = rdata_file + rsds_off
    # IMAGE_DEBUG_DIRECTORY (28 bytes)
    rdata.extend(struct.pack("<IIHHIIII", 0, 0, 0, 0, IMAGE_DEBUG_TYPE_CODEVIEW, len(rsds), rsds_rva, rsds_file))
    rdata.extend(b"\0" * (rsds_off - len(rdata)))
    rdata.extend(rsds)

    pe_main = build_pe_full(
        bytes(code),
        entry_rva=entry_rva,
        rdata=bytes(rdata),
        directories={
            IMAGE_DIRECTORY_ENTRY_EXPORT: (PE_RDATA_RVA, len(exp_bytes)),
            IMAGE_DIRECTORY_ENTRY_DEBUG: (PE_RDATA_RVA + dbg_dir_off, 28),
        },
    )

    publics = [
        (1, 0, "pdb_entry_fn"),
        (1, helper_rva - PE_TEXT_RVA, "pdb_conflict_name"),  # deliberate conflict with exported_alias
    ]
    pdb_match = build_minimal_pdb(guid_bytes, age, publics)
    pdb_wrong_guid = build_minimal_pdb(bytes(wrong_guid), age, publics)
    pdb_wrong_age = build_minimal_pdb(guid_bytes, 3, publics)

    files = {
        "pe_pdb_main.exe": pe_main,
        "pe_pdb_match.pdb": pdb_match,
        "pe_pdb_wrong_guid.pdb": pdb_wrong_guid,
        "pe_pdb_wrong_age.pdb": pdb_wrong_age,
    }
    spec: dict[str, Any] = {
        "kind": "pe_codeview_pdb_pair",
        "format": "PE32+",
        "main_file": "pe_pdb_main.exe",
        "debug_match_file": "pe_pdb_match.pdb",
        "debug_wrong_guid_file": "pe_pdb_wrong_guid.pdb",
        "debug_wrong_age_file": "pe_pdb_wrong_age.pdb",
        "expected_pdb_guid": guid_str,
        "expected_pdb_age": age,
        "expected_pdb_path": pdb_path,
        "expected_exports": [
            {"va": helper_va, "name": "exported_alias", "source": "pe_export"},
        ],
        "expected_pdb_symbols": [
            {"va": entry_va, "name": "pdb_entry_fn", "source": "pdb_public"},
            {"va": helper_va, "name": "pdb_conflict_name", "source": "pdb_public"},
        ],
        "expected_conflicts": [
            {"va": helper_va, "names": ["exported_alias", "pdb_conflict_name"]},
        ],
        "bidirectional_checks": [
            {"va": helper_va, "min_incoming": 1, "expected_incoming_from": [entry_va]},
        ],
    }
    return files, spec


# ---------------------------------------------------------------------------
# Fixture 7: pe_corrupt_imports.exe
# ---------------------------------------------------------------------------

def gen_pe_corrupt_imports() -> tuple[bytes, dict[str, Any]]:
    entry_rva = PE_TEXT_RVA
    entry_va = PE_IMAGE_BASE + entry_rva
    code = b"\xb8\x01\x00\x00\x00\xc3" + b"\x90" * 10
    exp_bytes = build_pe_export_dir(PE_RDATA_RVA, "pe_corrupt_imports.exe", [("surviving_export", entry_rva)])

    # IMAGE_DIRECTORY_ENTRY_IMPORT points outside image (0x4000 >= size_of_image 0x3000)
    pe_bytes = build_pe_full(
        code,
        entry_rva=entry_rva,
        rdata=exp_bytes,
        directories={
            IMAGE_DIRECTORY_ENTRY_EXPORT: (PE_RDATA_RVA, len(exp_bytes)),
            IMAGE_DIRECTORY_ENTRY_IMPORT: (0x9000, 40),
        },
    )
    spec: dict[str, Any] = {
        "kind": "pe_corrupt_imports",
        "format": "PE32+",
        "entry": entry_va,
        "expected_surviving_symbols": [{"va": entry_va, "name": "surviving_export", "source": "pe_export"}],
        "expected_imports_count": 0,
        "expected_diagnostic_nonempty": True,
    }
    return pe_bytes, spec


# ---------------------------------------------------------------------------
# Main generator
# ---------------------------------------------------------------------------

def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    groups: dict[str, Any] = {}
    file_hashes: dict[str, str] = {}

    def write_file(name: str, data: bytes) -> None:
        (out_dir / name).write_bytes(data)
        file_hashes[name] = hashlib.sha256(data).hexdigest()

    # 1. elf_plt_got_imports
    d1, s1 = gen_elf_plt_got_imports()
    write_file("elf_plt_got_imports", d1)
    s1["file"] = "elf_plt_got_imports"
    s1["sha256"] = file_hashes["elf_plt_got_imports"]
    groups["elf_plt_got_imports"] = s1

    # 2. elf_buildid_pair
    f2, s2 = gen_elf_buildid_pair()
    for fname, fdata in f2.items():
        write_file(fname, fdata)
    s2["sha256"] = {k: file_hashes[k] for k in f2}
    groups["elf_buildid_pair"] = s2

    # 3. elf_debuglink_pair
    f3, s3 = gen_elf_debuglink_pair()
    for fname, fdata in f3.items():
        write_file(fname, fdata)
    s3["sha256"] = {k: file_hashes[k] for k in f3}
    groups["elf_debuglink_pair"] = s3

    # 4. elf_corrupt_reloc
    d4, s4 = gen_elf_corrupt_reloc()
    write_file("elf_corrupt_reloc", d4)
    s4["file"] = "elf_corrupt_reloc"
    s4["sha256"] = file_hashes["elf_corrupt_reloc"]
    groups["elf_corrupt_reloc"] = s4

    # 5. pe_imports_relocs_exports.exe
    d5, s5 = gen_pe_imports_relocs_exports()
    write_file("pe_imports_relocs_exports.exe", d5)
    s5["file"] = "pe_imports_relocs_exports.exe"
    s5["sha256"] = file_hashes["pe_imports_relocs_exports.exe"]
    groups["pe_imports_relocs_exports"] = s5

    # 6. pe_codeview_pdb_pair
    f6, s6 = gen_pe_codeview_pdb_pair()
    for fname, fdata in f6.items():
        write_file(fname, fdata)
    s6["sha256"] = {k: file_hashes[k] for k in f6}
    groups["pe_codeview_pdb_pair"] = s6

    # 7. pe_corrupt_imports.exe
    d7, s7 = gen_pe_corrupt_imports()
    write_file("pe_corrupt_imports.exe", d7)
    s7["file"] = "pe_corrupt_imports.exe"
    s7["sha256"] = file_hashes["pe_corrupt_imports.exe"]
    groups["pe_corrupt_imports"] = s7

    main_binaries = [
        "elf_plt_got_imports",
        "elf_pair_stripped",
        "elf_crc_stripped",
        "elf_corrupt_reloc",
        "pe_imports_relocs_exports.exe",
        "pe_pdb_main.exe",
        "pe_corrupt_imports.exe",
    ]
    return {
        "schema_version": 1,
        "main_binaries": main_binaries,
        "groups": groups,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate R4.18.2 control fixtures.")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    ap.add_argument("--write-reference", action="store_true")
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = ap.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote reference to {args.reference}")
    print(f"Generated {len(ref['groups'])} fixture groups ({sum(1 if 'file' in g else len(g['sha256']) for g in ref['groups'].values())} files) in {args.out_dir}")


if __name__ == "__main__":
    main()
