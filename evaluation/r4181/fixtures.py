#!/usr/bin/env python3
"""Deterministic generator for 10 passive x86-64 R4.18.1 control fixtures.

Generates valid ELF64 and PE32+ binaries (never executed) exercising:
- >512 catalog scaling (ELF .eh_frame, ELF .symtab, PE .pdata + exports)
- Multi-source deduplication & duplicate FDE start VAs
- Missing metadata & all-or-nothing corrupt metadata rejection
- Budgeted on-demand `structure` expansion & fallback / fail-closed behavior

Optionally writes withheld ground truth to `evaluation/r4181/reference.json`
when `--write-reference` is supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

DEFAULT_OUT_DIR = Path("target/r4181-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4181/reference.json")

ELF_CODE_VA = 0x401000
ELF_CODE_FILE = 0x1000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


def put_i32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<i", buf, off, val)


def elf_phdr(
    buf: bytearray,
    index: int,
    p_type: int,
    p_flags: int,
    p_offset: int,
    p_vaddr: int,
    p_size: int,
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
        p_size,
        p_size,
        1,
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


def build_eh_frame_blob(
    meta_va: int,
    fdes: list[tuple[int, int]],
    *,
    version: int = 1,
) -> tuple[bytes, int]:
    """Build valid PT_GNU_EH_FRAME header + CIE + FDEs at `meta_va`.

    Returns `(metadata_bytes, eh_frame_hdr_len)`.
    """
    hdr_len = 12 + 8 * len(fdes)
    cie_off = align_up(hdr_len, 4)
    cie_bytes = bytes([
        16, 0, 0, 0,  # CIE length (excludes this 4-byte length field)
        0, 0, 0, 0,   # CIE ID = 0
        1,            # version = 1
        ord("z"), ord("R"), 0,
        1,            # code alignment factor = 1
        0x78,         # data alignment factor = -8 (SLEB128)
        16,           # return address register = 16 (rip)
        1,            # augmentation length = 1
        0x1B,         # FDE encoding: DW_EH_PE_pcrel | DW_EH_PE_sdata4
        0, 0, 0,      # padding to 20 bytes total
    ])
    total_len = cie_off + len(cie_bytes) + 20 * len(fdes)
    meta = bytearray(total_len)

    # .eh_frame_hdr
    meta[0] = version & 0xFF
    meta[1] = 0x1B  # eh_frame_ptr_enc: pcrel | sdata4
    meta[2] = 0x03  # fde_count_enc: udata4
    meta[3] = 0x3B  # table_enc: datarel | sdata4
    put_i32(meta, 4, (meta_va + cie_off) - (meta_va + 4))
    put32(meta, 8, len(fdes))

    meta[cie_off : cie_off + len(cie_bytes)] = cie_bytes
    for idx, (start_va, func_len) in enumerate(fdes):
        fde_off = cie_off + len(cie_bytes) + 20 * idx
        row_off = 12 + 8 * idx
        put_i32(meta, row_off, start_va - meta_va)
        put_i32(meta, row_off + 4, fde_off)
        put32(meta, fde_off, 16)  # FDE length
        put32(meta, fde_off + 4, fde_off + 4 - cie_off)  # CIE pointer
        put_i32(meta, fde_off + 8, start_va - (meta_va + fde_off + 8))
        put32(meta, fde_off + 12, func_len)
        # augmentation length = 0 + 3 pad bytes already zero
    return bytes(meta), hdr_len


def build_elf_with_unwind(
    code: bytes,
    entry_va: int,
    fdes: list[tuple[int, int]],
    *,
    unwind_version: int = 1,
    symbols: list[tuple[str, int, int]] | None = None,
) -> bytes:
    """Build ELF64 ET_EXEC with RX code segment, R metadata segment, PT_GNU_EH_FRAME, optional .symtab."""
    code_size = align_up(len(code), 0x100)
    meta_file = ELF_CODE_FILE + code_size
    meta_va = ELF_CODE_VA + code_size
    meta_bytes, hdr_len = build_eh_frame_blob(meta_va, fdes, version=unwind_version)
    meta_size = align_up(len(meta_bytes), 0x100)

    sym_blob = b""
    str_blob = b""
    shstr_blob = b""
    shoff = 0
    shnum = 0
    shstrndx = 0
    if symbols is not None:
        symtab_off = meta_file + meta_size
        str_parts = [b"\0"]
        sym_entries = [b"\0" * 24]
        cur_str = 1
        for name, va, size in symbols:
            nb = name.encode("ascii") + b"\0"
            str_parts.append(nb)
            # st_name, st_info (STB_GLOBAL|STT_FUNC=0x12), st_other=0, st_shndx=1 (.text), st_value, st_size
            sym_entries.append(struct.pack("<IBBHQQ", cur_str, 0x12, 0, 1, va, size))
            cur_str += len(nb)
        sym_blob = b"".join(sym_entries)
        str_blob = b"".join(str_parts)
        shstr_blob = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
        strtab_off = symtab_off + len(sym_blob)
        shstr_off = strtab_off + len(str_blob)
        shoff = align_up(shstr_off + len(shstr_blob), 8)
        shnum = 5
        shstrndx = 4
        total = shoff + shnum * 64
    else:
        total = meta_file + meta_size

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, 2, 62, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 3, 64, shnum, shstrndx)

    # PT_LOAD RX (code)
    elf_phdr(buf, 0, 1, 5, ELF_CODE_FILE, ELF_CODE_VA, len(code))
    # PT_LOAD R (unwind metadata)
    elf_phdr(buf, 1, 1, 4, meta_file, meta_va, len(meta_bytes))
    # PT_GNU_EH_FRAME
    elf_phdr(buf, 2, 0x6474E550, 4, meta_file, meta_va, hdr_len)

    buf[ELF_CODE_FILE : ELF_CODE_FILE + len(code)] = code
    buf[meta_file : meta_file + len(meta_bytes)] = meta_bytes

    if symbols is not None:
        buf[symtab_off : symtab_off + len(sym_blob)] = sym_blob
        buf[strtab_off : strtab_off + len(str_blob)] = str_blob
        buf[shstr_off : shstr_off + len(shstr_blob)] = shstr_blob
        # Section 0: NULL
        # Section 1: .text (PROGBITS, ALLOC|EXECINSTR)
        elf_shdr(buf, shoff, 1, 1, 1, 6, ELF_CODE_VA, ELF_CODE_FILE, len(code), 0, 0, 16, 0)
        # Section 2: .symtab (SYMTAB)
        elf_shdr(buf, shoff, 2, 7, 2, 0, 0, symtab_off, len(sym_blob), 3, 1, 8, 24)
        # Section 3: .strtab (STRTAB)
        elf_shdr(buf, shoff, 3, 15, 3, 0, 0, strtab_off, len(str_blob), 0, 0, 1, 0)
        # Section 4: .shstrtab (STRTAB)
        elf_shdr(buf, shoff, 4, 23, 3, 0, 0, shstr_off, len(shstr_blob), 0, 0, 1, 0)

    return bytes(buf)


def build_elf_code_only(code: bytes, entry_va: int, symbols: list[tuple[str, int, int]] | None = None) -> bytes:
    """Build ELF64 ET_EXEC with RX code segment and optional .symtab (no PT_GNU_EH_FRAME)."""
    sym_blob = b""
    str_blob = b""
    shstr_blob = b""
    shoff = 0
    shnum = 0
    shstrndx = 0
    if symbols is not None:
        symtab_off = align_up(ELF_CODE_FILE + len(code), 0x100)
        str_parts = [b"\0"]
        sym_entries = [b"\0" * 24]
        cur_str = 1
        for name, va, size in symbols:
            nb = name.encode("ascii") + b"\0"
            str_parts.append(nb)
            sym_entries.append(struct.pack("<IBBHQQ", cur_str, 0x12, 0, 1, va, size))
            cur_str += len(nb)
        sym_blob = b"".join(sym_entries)
        str_blob = b"".join(str_parts)
        shstr_blob = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
        strtab_off = symtab_off + len(sym_blob)
        shstr_off = strtab_off + len(str_blob)
        shoff = align_up(shstr_off + len(shstr_blob), 8)
        shnum = 5
        shstrndx = 4
        total = shoff + shnum * 64
    else:
        total = ELF_CODE_FILE + len(code)

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, 2, 62, 1)
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 1, 64, shnum, shstrndx)
    elf_phdr(buf, 0, 1, 5, ELF_CODE_FILE, ELF_CODE_VA, len(code))
    buf[ELF_CODE_FILE : ELF_CODE_FILE + len(code)] = code

    if symbols is not None:
        buf[symtab_off : symtab_off + len(sym_blob)] = sym_blob
        buf[strtab_off : strtab_off + len(str_blob)] = str_blob
        buf[shstr_off : shstr_off + len(shstr_blob)] = shstr_blob
        elf_shdr(buf, shoff, 1, 1, 1, 6, ELF_CODE_VA, ELF_CODE_FILE, len(code), 0, 0, 16, 0)
        elf_shdr(buf, shoff, 2, 7, 2, 0, 0, symtab_off, len(sym_blob), 3, 1, 8, 24)
        elf_shdr(buf, shoff, 3, 15, 3, 0, 0, strtab_off, len(str_blob), 0, 0, 1, 0)
        elf_shdr(buf, shoff, 4, 23, 3, 0, 0, shstr_off, len(shstr_blob), 0, 0, 1, 0)

    return bytes(buf)


def build_pe_image(
    code: bytes,
    entry_rva: int = PE_TEXT_RVA,
    pdata_entries: list[tuple[int, int]] | None = None,
    exports: list[tuple[str, int]] | None = None,
    corrupt_export_ordinal_idx: int | None = None,
) -> bytes:
    """Build valid PE32+ AMD64 binary with .text and optional .rdata holding .pdata + export dir."""
    text_vsize = max(len(code), 16)
    text_raw_size = align_up(max(len(code), 0x200), 0x200)
    rdata_rva = align_up(PE_TEXT_RVA + text_vsize, 0x1000)
    rdata_file = PE_TEXT_FILE + text_raw_size

    rdata = bytearray()
    exc_dir = (0, 0)
    exp_dir = (0, 0)

    has_rdata = bool(pdata_entries) or bool(exports)
    if has_rdata:
        # Place a minimal 4-byte UNWIND_INFO at offset 0 of .rdata
        unwind_rva = rdata_rva
        rdata.extend(b"\x01\x00\x00\x00")

        if pdata_entries:
            pdata_off = align_up(len(rdata), 4)
            rdata.extend(b"\0" * (pdata_off - len(rdata)))
            pdata_rva = rdata_rva + pdata_off
            for begin_rva, end_rva in pdata_entries:
                rdata.extend(struct.pack("<III", begin_rva, end_rva, unwind_rva))
            exc_dir = (pdata_rva, len(pdata_entries) * 12)

        if exports:
            exp_off = align_up(len(rdata), 4)
            rdata.extend(b"\0" * (exp_off - len(rdata)))
            exp_rva = rdata_rva + exp_off
            n = len(exports)
            funcs_off = exp_off + 40
            names_off = funcs_off + 4 * n
            ords_off = names_off + 4 * n
            strs_off = ords_off + 2 * n

            str_buf = bytearray()
            dll_name = b"fixture.dll\0"
            dll_name_rva = rdata_rva + strs_off + len(str_buf)
            str_buf.extend(dll_name)
            name_rvas: list[int] = []
            for name, _ in exports:
                name_rvas.append(rdata_rva + strs_off + len(str_buf))
                str_buf.extend(name.encode("ascii") + b"\0")

            exp_total_size = (strs_off + len(str_buf)) - exp_off
            rdata.extend(b"\0" * exp_total_size)
            # IMAGE_EXPORT_DIRECTORY (40 bytes)
            struct.pack_into("<I", rdata, exp_off + 12, dll_name_rva)
            struct.pack_into("<I", rdata, exp_off + 16, 1)  # Base
            struct.pack_into("<I", rdata, exp_off + 20, n)  # NumberOfFunctions
            struct.pack_into("<I", rdata, exp_off + 24, n)  # NumberOfNames
            struct.pack_into("<I", rdata, exp_off + 28, rdata_rva + funcs_off)
            struct.pack_into("<I", rdata, exp_off + 32, rdata_rva + names_off)
            struct.pack_into("<I", rdata, exp_off + 36, rdata_rva + ords_off)

            for i, (_, func_rva) in enumerate(exports):
                struct.pack_into("<I", rdata, funcs_off + 4 * i, func_rva)
                struct.pack_into("<I", rdata, names_off + 4 * i, name_rvas[i])
                ord_val = n + 5 if corrupt_export_ordinal_idx == i else i
                struct.pack_into("<H", rdata, ords_off + 2 * i, ord_val)
            rdata[strs_off : strs_off + len(str_buf)] = str_buf
            exp_dir = (exp_rva, exp_total_size)

    num_sections = 2 if has_rdata else 1
    rdata_vsize = len(rdata)
    rdata_raw_size = align_up(rdata_vsize, 0x200) if has_rdata else 0
    size_of_image = align_up(rdata_rva + rdata_vsize, 0x1000) if has_rdata else align_up(PE_TEXT_RVA + text_vsize, 0x1000)
    total_size = PE_TEXT_FILE + text_raw_size + rdata_raw_size

    buf = bytearray(total_size)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", buf, 0x84, 0x8664, num_sections)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    put32(buf, 0x9C, text_raw_size)
    put32(buf, 0xA0, rdata_raw_size)
    put32(buf, 0xA8, entry_rva)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)  # SectionAlignment
    put32(buf, 0xBC, 0x200)   # FileAlignment
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, size_of_image)
    put32(buf, 0xD4, PE_TEXT_FILE)  # SizeOfHeaders
    struct.pack_into("<H", buf, 0xDC, 3)  # CUI
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)  # NumberOfRvaAndSizes

    # Data directories start at 0x108 (8 bytes each)
    # 0: EXPORT
    put32(buf, 0x108, exp_dir[0])
    put32(buf, 0x10C, exp_dir[1])
    # 3: EXCEPTION
    put32(buf, 0x120, exc_dir[0])
    put32(buf, 0x124, exc_dir[1])

    # Section 0: .text
    buf[0x188:0x190] = b".text\0\0\0"
    struct.pack_into("<IIII", buf, 0x190, text_vsize, PE_TEXT_RVA, text_raw_size, PE_TEXT_FILE)
    put32(buf, 0x1AC, 0x6000_0020)

    if has_rdata:
        buf[0x1B0:0x1B8] = b".rdata\0\0"
        struct.pack_into("<IIII", buf, 0x1B8, rdata_vsize, rdata_rva, rdata_raw_size, rdata_file)
        put32(buf, 0x1D4, 0x4000_0040)

    buf[PE_TEXT_FILE : PE_TEXT_FILE + len(code)] = code
    if has_rdata:
        buf[rdata_file : rdata_file + len(rdata)] = rdata
    return bytes(buf)


def call_rel32(from_off: int, target_off: int) -> bytes:
    rel = target_off - (from_off + 5)
    return b"\xe8" + struct.pack("<i", rel)


def nop_ret_stub(size: int = 16) -> bytes:
    assert size >= 2
    return b"\x90" * (size - 1) + b"\xc3"


def build_budget_chain_code() -> tuple[bytes, int, list[int], int, int]:
    """Build 8-insn caller calling 3 callees of 20 insns each (68 insns total).

    Returns (code, caller_off, callee_offs, caller_insn_count, total_insn_count).
    """
    code = bytearray()
    # Caller (8 instructions):
    # 0: mov eax, 1 (5)
    # 1: call c1    (5) -> patch at 5
    # 2: add eax, 1 (3)
    # 3: call c2    (5) -> patch at 13
    # 4: add eax, 2 (3)
    # 5: call c3    (5) -> patch at 21
    # 6: add eax, 3 (3)
    # 7: ret        (1)
    # Total caller bytes = 30 -> pad to 0x20 for neat callee alignment
    caller_off = 0
    callee1_off = 0x20
    callee2_off = 0x60
    callee3_off = 0xA0

    code.extend(b"\xb8\x01\x00\x00\x00")
    code.extend(call_rel32(len(code), callee1_off))
    code.extend(b"\x83\xc0\x01")
    code.extend(call_rel32(len(code), callee2_off))
    code.extend(b"\x83\xc0\x02")
    code.extend(call_rel32(len(code), callee3_off))
    code.extend(b"\x83\xc0\x03")
    code.extend(b"\xc3")
    assert len(code) == 30
    code.extend(b"\x90" * (callee1_off - len(code)))

    def append_callee(target_off: int, val: int) -> None:
        assert len(code) == target_off
        # 19x `add eax, val` (3 bytes each = 57 bytes) + `ret` (1 byte) = 58 bytes, 20 insns
        for _ in range(19):
            code.extend(bytes([0x83, 0xC0, val & 0x7F]))
        code.extend(b"\xc3")

    append_callee(callee1_off, 1)
    code.extend(b"\x90" * (callee2_off - len(code)))
    append_callee(callee2_off, 2)
    code.extend(b"\x90" * (callee3_off - len(code)))
    append_callee(callee3_off, 3)

    return bytes(code), caller_off, [callee1_off, callee2_off, callee3_off], 8, 68


def generate_all(out_dir: Path) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    fixtures_ref: dict[str, object] = {}

    def save(name: str, data: bytes, spec: dict[str, object]) -> None:
        path = out_dir / name
        path.write_bytes(data)
        spec["file"] = name
        spec["sha256"] = hashlib.sha256(data).hexdigest()
        fixtures_ref[name] = spec

    # 1. elf_large_600_unwind
    n = 600
    code = b"".join(nop_ret_stub(16) for _ in range(n))
    fdes = [(ELF_CODE_VA + 16 * i, 16) for i in range(n)]
    starts = [ELF_CODE_VA + 16 * i for i in range(n)]
    unwind_ends = {str(ELF_CODE_VA + 16 * i): ELF_CODE_VA + 16 * (i + 1) for i in range(n)}
    save(
        "elf_large_600_unwind",
        build_elf_with_unwind(code, ELF_CODE_VA, fdes),
        {
            "kind": "elf_large_600_unwind",
            "format": "ELF64",
            "expected_starts": starts,
            "expected_unwind_ends": unwind_ends,
            "expected_runtime_ends": {},
            "expected_truncated": False,
            "expected_duplicate_starts_min": 0,
            "evidence_checks": [
                {"evidence": "unwind", "expected_starts": starts},
                {"evidence": "entry", "expected_starts": [ELF_CODE_VA]},
            ],
            "page_limits": [50, 128, 256, 512],
        },
    )

    # 2. elf_large_600_symtab
    syms = [(f"fn_{i:04d}", ELF_CODE_VA + 16 * i, 16) for i in range(n)]
    save(
        "elf_large_600_symtab",
        build_elf_code_only(code, ELF_CODE_VA, symbols=syms),
        {
            "kind": "elf_large_600_symtab",
            "format": "ELF64",
            "expected_starts": starts,
            "expected_names": {str(ELF_CODE_VA + 16 * i): [f"fn_{i:04d}"] for i in range(n)},
            "expected_unwind_ends": {},
            "expected_runtime_ends": {},
            "expected_truncated": False,
            "expected_duplicate_starts_min": 0,
            "evidence_checks": [
                {"evidence": "elf", "expected_starts": starts},
            ],
            "page_limits": [50, 128, 256, 512],
        },
    )

    # 3. pe_large_600_pdata_exports
    pe_starts = [PE_IMAGE_BASE + PE_TEXT_RVA + 16 * i for i in range(n)]
    pdata = [(PE_TEXT_RVA + 16 * i, PE_TEXT_RVA + 16 * (i + 1)) for i in range(n)]
    pe_exports = [(f"exp_{i:04d}", PE_TEXT_RVA + 16 * i) for i in range(n)]
    save(
        "pe_large_600_pdata_exports.exe",
        build_pe_image(code, entry_rva=PE_TEXT_RVA, pdata_entries=pdata, exports=pe_exports),
        {
            "kind": "pe_large_600_pdata_exports",
            "format": "PE32+",
            "expected_starts": pe_starts,
            "expected_names": {str(PE_IMAGE_BASE + PE_TEXT_RVA + 16 * i): [f"exp_{i:04d}"] for i in range(n)},
            "expected_runtime_ends": {str(PE_IMAGE_BASE + PE_TEXT_RVA + 16 * i): PE_IMAGE_BASE + PE_TEXT_RVA + 16 * (i + 1) for i in range(n)},
            "expected_unwind_ends": {},
            "expected_truncated": False,
            "expected_duplicate_starts_min": 0,
            "evidence_checks": [
                {"evidence": "export", "expected_starts": pe_starts},
                {"evidence": "runtime", "expected_starts": pe_starts},
            ],
            "page_limits": [50, 128, 256, 512],
        },
    )

    # 4. elf_duplicate_and_multi_source
    # f0 (+0): call f1 (+0); call f1 (+5); add eax, 1 (+10); ret (+13); nop; nop
    # f1 (+16): shared callee (16B)
    # f2 (+32): duplicate FDE start (lengths 8 and 16 -> max end = +48)
    # f3 (+48): symtab-only fn
    # f4 (+64): unwind-only fn
    dup_code = bytearray()
    dup_code.extend(call_rel32(0, 16))
    dup_code.extend(call_rel32(5, 16))
    dup_code.extend(b"\x83\xc0\x01\xc3\x90\x90")
    assert len(dup_code) == 16
    dup_code.extend(nop_ret_stub(16))  # f1
    dup_code.extend(nop_ret_stub(7) + b"\x90" + nop_ret_stub(8))  # f2: valid at +0..8 and +0..16
    dup_code.extend(nop_ret_stub(16))  # f3
    dup_code.extend(nop_ret_stub(16))  # f4
    dup_f0, dup_f1, dup_f2, dup_f3, dup_f4 = [ELF_CODE_VA + 16 * i for i in range(5)]
    dup_fdes = [
        (dup_f0, 16),
        (dup_f1, 16),
        (dup_f2, 8),
        (dup_f2, 16),
        (dup_f4, 16),
    ]
    dup_syms = [
        ("_start", dup_f0, 16),
        ("shared_callee", dup_f1, 16),
        ("dup_unwind_fn", dup_f2, 16),
        ("sym_only_fn", dup_f3, 16),
    ]
    save(
        "elf_duplicate_and_multi_source",
        build_elf_with_unwind(bytes(dup_code), dup_f0, dup_fdes, symbols=dup_syms),
        {
            "kind": "elf_duplicate_and_multi_source",
            "format": "ELF64",
            "expected_starts": [dup_f0, dup_f1, dup_f2, dup_f3, dup_f4],
            "expected_unwind_ends": {
                str(dup_f0): dup_f0 + 16,
                str(dup_f1): dup_f1 + 16,
                str(dup_f2): dup_f2 + 16,  # max(8, 16)
                str(dup_f4): dup_f4 + 16,
            },
            "expected_calls": {
                str(dup_f1): [dup_f0, dup_f0 + 5],
            },
            "expected_truncated": False,
            "expected_duplicate_starts_min": 1,
            "no_calls_removes_only_call_edges": True,
        },
    )

    # 5. elf_missing_metadata: stripped ELF64, entry calls 3 callees
    miss_code = bytearray()
    miss_code.extend(call_rel32(0, 0x20))
    miss_code.extend(call_rel32(5, 0x30))
    miss_code.extend(call_rel32(10, 0x40))
    miss_code.extend(b"\xc3")
    miss_code.extend(b"\x90" * (0x20 - len(miss_code)))
    miss_code.extend(nop_ret_stub(16))
    miss_code.extend(nop_ret_stub(16))
    miss_code.extend(nop_ret_stub(16))
    miss_elf_starts = [ELF_CODE_VA, ELF_CODE_VA + 0x20, ELF_CODE_VA + 0x30, ELF_CODE_VA + 0x40]
    save(
        "elf_missing_metadata",
        build_elf_code_only(bytes(miss_code), ELF_CODE_VA, symbols=None),
        {
            "kind": "elf_missing_metadata",
            "format": "ELF64",
            "expected_starts": miss_elf_starts,
            "expected_truncated": False,
            "expected_diagnostic_substrings": ["symbol"],
        },
    )

    # 6. elf_corrupt_unwind: valid entry + 2 callees + valid .symtab (incl. detached) + corrupt PT_GNU_EH_FRAME
    cu_code = bytearray()
    cu_code.extend(call_rel32(0, 0x20))
    cu_code.extend(call_rel32(5, 0x30))
    cu_code.extend(b"\xc3")
    cu_code.extend(b"\x90" * (0x20 - len(cu_code)))
    cu_code.extend(nop_ret_stub(16))  # c1
    cu_code.extend(nop_ret_stub(16))  # c2
    cu_code.extend(nop_ret_stub(16))  # sym_detached (+0x40)
    cu_code.extend(nop_ret_stub(16))  # corrupt_only (+0x50) - ONLY in corrupt unwind table
    cu_starts = [ELF_CODE_VA, ELF_CODE_VA + 0x20, ELF_CODE_VA + 0x30, ELF_CODE_VA + 0x40]
    cu_forbidden = [ELF_CODE_VA + 0x50]
    cu_fdes = [(ELF_CODE_VA, 16), (ELF_CODE_VA + 0x50, 16)]
    cu_syms = [("_start", ELF_CODE_VA, 11), ("sym_detached", ELF_CODE_VA + 0x40, 16)]
    save(
        "elf_corrupt_unwind",
        build_elf_with_unwind(bytes(cu_code), ELF_CODE_VA, cu_fdes, unwind_version=2, symbols=cu_syms),
        {
            "kind": "elf_corrupt_unwind",
            "format": "ELF64",
            "expected_starts": cu_starts,
            "forbidden_starts": cu_forbidden,
            "forbidden_flags": ["elf_unwind"],
            "expected_truncated": False,
            "expected_diagnostic_substrings": ["ELF unwind starts unavailable"],
        },
    )

    # 7. pe_missing_metadata: stripped PE32+, entry calls 3 callees
    miss_pe_starts = [
        PE_IMAGE_BASE + PE_TEXT_RVA,
        PE_IMAGE_BASE + PE_TEXT_RVA + 0x20,
        PE_IMAGE_BASE + PE_TEXT_RVA + 0x30,
        PE_IMAGE_BASE + PE_TEXT_RVA + 0x40,
    ]
    save(
        "pe_missing_metadata.exe",
        build_pe_image(bytes(miss_code), entry_rva=PE_TEXT_RVA),
        {
            "kind": "pe_missing_metadata",
            "format": "PE32+",
            "expected_starts": miss_pe_starts,
            "expected_truncated": False,
            "expected_diagnostic_substrings": ["PE runtime ranges unavailable"],
        },
    )

    # 8. pe_corrupt_exports: valid entry + valid .pdata (5 fns) + corrupt Export Dir (ordinal OOB on idx 1)
    ce_code = b"".join(nop_ret_stub(16) for _ in range(6))  # 0..4 in .pdata, 5 ONLY in corrupt exports
    ce_pdata = [(PE_TEXT_RVA + 16 * i, PE_TEXT_RVA + 16 * (i + 1)) for i in range(5)]
    ce_exports = [
        ("should_not_leak", PE_TEXT_RVA + 16 * 5),  # valid entry BEFORE corrupt entry
        ("bad_ordinal", PE_TEXT_RVA + 16 * 1),
    ]
    ce_starts = [PE_IMAGE_BASE + PE_TEXT_RVA + 16 * i for i in range(5)]
    ce_forbidden = [PE_IMAGE_BASE + PE_TEXT_RVA + 16 * 5]
    save(
        "pe_corrupt_exports.exe",
        build_pe_image(
            ce_code,
            entry_rva=PE_TEXT_RVA,
            pdata_entries=ce_pdata,
            exports=ce_exports,
            corrupt_export_ordinal_idx=1,
        ),
        {
            "kind": "pe_corrupt_exports",
            "format": "PE32+",
            "expected_starts": ce_starts,
            "forbidden_starts": ce_forbidden,
            "forbidden_flags": ["export"],
            "forbidden_names": ["should_not_leak", "bad_ordinal"],
            "expected_runtime_ends": {str(PE_IMAGE_BASE + PE_TEXT_RVA + 16 * i): PE_IMAGE_BASE + PE_TEXT_RVA + 16 * (i + 1) for i in range(5)},
            "expected_truncated": False,
            "expected_diagnostic_substrings": ["PE exports unavailable"],
        },
    )

    # 9 & 10. elf_budget_expansion & pe_budget_expansion
    b_code, caller_off, callee_offs, caller_insns, total_insns = build_budget_chain_code()
    save(
        "elf_budget_expansion",
        build_elf_code_only(b_code, ELF_CODE_VA + caller_off, symbols=None),
        {
            "kind": "elf_budget_expansion",
            "format": "ELF64",
            "expected_starts": [ELF_CODE_VA + caller_off] + [ELF_CODE_VA + o for o in callee_offs],
            "expected_truncated": False,
            "budget_checks": {
                "start": ELF_CODE_VA + caller_off,
                "callee_starts": [ELF_CODE_VA + o for o in callee_offs],
                "caller_lines": caller_insns,
                "total_lines": total_insns,
                "fallback_max_lines": 16,
                "fail_max_lines": 4,
                "full_max_lines": 256,
            },
        },
    )
    pe_b_base = PE_IMAGE_BASE + PE_TEXT_RVA
    save(
        "pe_budget_expansion.exe",
        build_pe_image(b_code, entry_rva=PE_TEXT_RVA + caller_off),
        {
            "kind": "pe_budget_expansion",
            "format": "PE32+",
            "expected_starts": [pe_b_base + caller_off] + [pe_b_base + o for o in callee_offs],
            "expected_truncated": False,
            "budget_checks": {
                "start": pe_b_base + caller_off,
                "callee_starts": [pe_b_base + o for o in callee_offs],
                "caller_lines": caller_insns,
                "total_lines": total_insns,
                "fallback_max_lines": 16,
                "fail_max_lines": 4,
                "full_max_lines": 256,
            },
        },
    )

    return {"schema_version": 1, "fixtures": fixtures_ref}


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate R4.18.1 control fixtures.")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    ap.add_argument("--write-reference", action="store_true")
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = ap.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote reference to {args.reference}")
    print(f"Generated {len(ref['fixtures'])} fixtures in {args.out_dir}")


if __name__ == "__main__":
    main()
