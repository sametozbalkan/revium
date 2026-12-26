#!/usr/bin/env python3
"""Deterministic generator for R4.18.13 ("Worker isolation") blind controls.

Pure Python 3 stdlib — zero external packages, zero compilers/assemblers required.
Generates:
1. Checked-in minimized malformed regression corpus under `evaluation/r41813/corpus/`
   (14 files, each strictly < 4 KiB).
2. Passive synthetic test binaries, provider fixtures, and malformed exchange JSON into
   `--out-dir` (default: `target/r41813-fixtures/`).
3. Frozen ground-truth metadata into `evaluation/r41813/reference.json` with
   `--write-reference`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41813-fixtures")
DEFAULT_CORPUS_DIR = SCRIPT_DIR / "corpus"
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400

# ELF constants
ET_EXEC = 2
EM_X86_64 = 62
EV_CURRENT = 1
PT_LOAD = 1
PT_GNU_EH_FRAME = 0x6474E550
PF_X = 1
PF_W = 2
PF_R = 4

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHF_ALLOC = 2
SHF_WRITE = 1
SHF_EXECINSTR = 4

STB_GLOBAL = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000
IMAGE_SCN_MEM_WRITE = 0x8000_0000

MAX_CORPUS_BYTES = 4096
SPARSE_FILE_SIZE = 64 * 1024 * 1024 + 4096  # 67,112,960 bytes (> 64 MiB worker limit)


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put_i32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<i", buf, off, val)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex(va: int) -> str:
    return f"0x{va:x}"


def pack_strtab(names: list[str], *, encoding: str = "latin1") -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode(encoding) + b"\x00")
    return bytes(out), offsets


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
        "<IIQQQQQQ", buf, at, p_type, p_flags, p_offset, p_vaddr, p_vaddr, p_filesz, p_memsz, p_align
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


def build_eh_frame_blob(meta_va: int, fdes: list[tuple[int, int]]) -> tuple[bytes, int]:
    sorted_fdes = sorted(fdes, key=lambda pair: pair[0])
    hdr_len = 12 + 8 * len(sorted_fdes)
    cie_off = align_up(hdr_len, 4)
    cie_bytes = bytes([
        16, 0, 0, 0,
        0, 0, 0, 0,
        1,
        ord("z"), ord("R"), 0,
        1,
        0x78,
        16,
        1,
        0x1B,
        0, 0, 0,
    ])
    total_len = cie_off + len(cie_bytes) + 20 * len(sorted_fdes)
    meta = bytearray(total_len)
    meta[0] = 1
    meta[1] = 0x1B
    meta[2] = 0x03
    meta[3] = 0x3B
    put_i32(meta, 4, (meta_va + cie_off) - (meta_va + 4))
    put32(meta, 8, len(sorted_fdes))
    meta[cie_off : cie_off + len(cie_bytes)] = cie_bytes
    for idx, (start_va, func_len) in enumerate(sorted_fdes):
        fde_off = cie_off + len(cie_bytes) + 20 * idx
        row_off = 12 + 8 * idx
        put_i32(meta, row_off, start_va - meta_va)
        put_i32(meta, row_off + 4, fde_off)
        put32(meta, fde_off, 16)
        put32(meta, fde_off + 4, fde_off + 4 - cie_off)
        put_i32(meta, fde_off + 8, start_va - (meta_va + fde_off + 8))
        put32(meta, fde_off + 12, func_len)
    return bytes(meta), hdr_len


def build_clean_elf(
    *,
    sym_names: tuple[str, str, str] = ("add_fn", "mul_fn", "caller_fn"),
    sparse_size: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    rx_file, rx_va = 0x2000, ELF_BASE_VA + 0x2000
    rw_file, rw_va = 0x3000, ELF_BASE_VA + 0x3000

    # Code layout:
    #   add_fn(edi, esi) -> lea eax, [rdi+rsi]; add eax, 3; ret
    add_va = rx_va
    add_code = b"\x8d\x04\x37\x83\xc0\x03\xc3"
    #   mul_fn(edi, esi) -> mov eax, edi; imul eax, esi; ret
    mul_off = align_up(len(add_code), 16)
    mul_va = rx_va + mul_off
    mul_code = b"\x89\xf8\x0f\xaf\xc6\xc3"
    #   caller_fn(edi, esi) -> sub rsp, 8; call add_fn; add eax, 1; add rsp, 8; ret
    caller_off = mul_off + align_up(len(mul_code), 16)
    caller_va = rx_va + caller_off
    disp_add = add_va - (caller_va + 4 + 5)
    caller_code = (
        b"\x48\x83\xec\x08"
        + b"\xe8" + struct.pack("<i", disp_add)
        + b"\x83\xc0\x01"
        + b"\x48\x83\xc4\x08"
        + b"\xc3"
    )

    code = bytearray(caller_off + len(caller_code))
    code[0 : len(add_code)] = add_code
    code[mul_off : mul_off + len(mul_code)] = mul_code
    code[caller_off : caller_off + len(caller_code)] = caller_code

    fdes = [
        (add_va, len(add_code)),
        (mul_va, len(mul_code)),
        (caller_va, len(caller_code)),
    ]

    ro_str = b"revium-r41813-rodata\x00"
    ro_blob = bytearray(ro_str)
    ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
    eh_off = len(ro_blob)
    eh_va = ro_va + eh_off
    eh_bytes, eh_hdr_len = build_eh_frame_blob(eh_va, fdes)
    ro_blob.extend(eh_bytes)
    eh_file_off = ro_file + eh_off

    rw_blob = struct.pack("<QQ", 0x1122334455667788, 0x0)

    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, ro_va, ro_file, len(ro_str), 0, 0, 16, 0),
        (".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, eh_va, eh_file_off, eh_hdr_len, 0, 0, 4, 0),
        (
            ".eh_frame",
            SHT_PROGBITS,
            SHF_ALLOC,
            eh_va + align_up(eh_hdr_len, 4),
            eh_file_off + align_up(eh_hdr_len, 4),
            len(eh_bytes) - align_up(eh_hdr_len, 4),
            0,
            0,
            4,
            0,
        ),
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, rx_va, rx_file, len(code), 0, 0, 16, 0),
        (".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, rw_va, rw_file, len(rw_blob), 0, 0, 8, 0),
    ]
    text_sec_idx = 4

    syms = [
        (sym_names[0], add_va, len(add_code)),
        (sym_names[1], mul_va, len(mul_code)),
        (sym_names[2], caller_va, len(caller_code)),
    ]
    strtab, str_off = pack_strtab([s[0] for s in syms], encoding="latin1")
    symtab = bytearray(24)
    for name, va, sz in syms:
        symtab.extend(struct.pack("<IBBHQQ", str_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, text_sec_idx, va, sz))

    sym_file = 0x4000
    str_file = sym_file + align_up(len(symtab), 16)
    str_idx = len(sections) + 2
    sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(symtab), str_idx, 1, 8, 24))
    sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(strtab), 0, 0, 1, 0))

    shstr_names = [s[0] for s in sections] + [".shstrtab"]
    shstr, sh_map = pack_strtab(shstr_names, encoding="ascii")
    shstr_file = align_up(str_file + len(strtab), 16)
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))
    shstr_idx = len(sections)

    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64
    if sparse_size is not None:
        assert sparse_size > total
        final_total = sparse_size
    else:
        final_total = total

    phdrs = [
        (PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob), 0x1000),
        (PT_LOAD, PF_R | PF_X, rx_file, rx_va, len(code), len(code), 0x1000),
        (PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_blob), len(rw_blob), 0x1000),
        (PT_GNU_EH_FRAME, PF_R, eh_file_off, eh_va, eh_hdr_len, eh_hdr_len, 4),
    ]

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, caller_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, len(phdrs), 64, shnum, shstr_idx)

    for i, ph in enumerate(phdrs):
        elf_phdr(buf, i, *ph)
    buf[ro_file : ro_file + len(ro_blob)] = ro_blob
    buf[rx_file : rx_file + len(code)] = code
    buf[rw_file : rw_file + len(rw_blob)] = rw_blob
    buf[sym_file : sym_file + len(symtab)] = symtab
    buf[str_file : str_file + len(strtab)] = strtab
    buf[shstr_file : shstr_file + len(shstr)] = shstr
    for i, (sname, stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize) in enumerate(sections, start=1):
        elf_shdr(buf, shoff, i, sh_map[sname], stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize)

    if sparse_size is not None:
        buf = bytes(buf) + b"\x00" * (final_total - len(buf))
    else:
        buf = bytes(buf)

    meta = {
        "format": "ELF64",
        "entry_va_hex": _hex(caller_va),
        "rodata_va_hex": _hex(ro_va),
        "functions": {
            sym_names[0]: {"va": add_va, "va_hex": _hex(add_va), "size": len(add_code)},
            sym_names[1]: {"va": mul_va, "va_hex": _hex(mul_va), "size": len(mul_code)},
            sym_names[2]: {"va": caller_va, "va_hex": _hex(caller_va), "size": len(caller_code)},
        },
        "size_bytes": len(buf),
    }
    return buf, meta


def build_clean_pe() -> tuple[bytes, dict[str, Any]]:
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x1000
    add_va = text_va
    add_code = b"\x8d\x04\x11\x83\xc0\x05\xc3"  # lea eax, [rcx+rdx]; add eax, 5; ret
    mul_off = 0x10
    mul_va = text_va + mul_off
    mul_code = b"\x89\xc8\x0f\xaf\xc2\xc3"      # mov eax, ecx; imul eax, edx; ret

    code = bytearray(0x200)
    code[0 : len(add_code)] = add_code
    code[mul_off : mul_off + len(mul_code)] = mul_code

    rdata = bytearray(b"revium-r41813-pe\x00\x00\x00\x00")
    unwind_rva = rdata_rva + len(rdata)
    rdata.extend(b"\x01\x00\x00\x00")
    pdata_rva = rdata_rva + len(rdata)
    rdata.extend(struct.pack("<III", add_va - PE_IMAGE_BASE, add_va - PE_IMAGE_BASE + len(add_code), unwind_rva))
    rdata.extend(struct.pack("<III", mul_va - PE_IMAGE_BASE, mul_va - PE_IMAGE_BASE + len(mul_code), unwind_rva))

    rdata_raw = align_up(len(rdata), 0x200)
    rdata_file = PE_TEXT_FILE + 0x200
    buf = bytearray(rdata_file + rdata_raw)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, 2)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    put32(buf, 0x9C, 0x200)
    put32(buf, 0xA8, PE_TEXT_RVA)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, 0x3000)
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)
    put32(buf, 0x108 + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, pdata_rva)
    put32(buf, 0x10C + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, 24)

    # .text
    struct.pack_into("<8sIIII", buf, 0x188, b".text\x00\x00\x00", 0x20, PE_TEXT_RVA, 0x200, PE_TEXT_FILE)
    put32(buf, 0x188 + 36, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)
    # .rdata
    struct.pack_into("<8sIIII", buf, 0x188 + 40, b".rdata\x00\x00", len(rdata), rdata_rva, rdata_raw, rdata_file)
    put32(buf, 0x188 + 40 + 36, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)

    buf[PE_TEXT_FILE : PE_TEXT_FILE + len(code)] = code
    buf[rdata_file : rdata_file + len(rdata)] = rdata

    return bytes(buf), {
        "format": "PE32+",
        "entry_va_hex": _hex(add_va),
        "functions": {
            "add_fn": {"va": add_va, "va_hex": _hex(add_va), "size": len(add_code)},
            "mul_fn": {"va": mul_va, "va_hex": _hex(mul_va), "size": len(mul_code)},
        },
        "size_bytes": len(buf),
    }


# ---------------------------------------------------------------------------
# Minimized Malformed Regression Corpus (14 files, each < 4 KiB)
# ---------------------------------------------------------------------------

def _mk_elf_hdr(e_phnum: int = 1, e_shnum: int = 0, e_shoff: int = 0) -> bytearray:
    buf = bytearray(64)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, 0x401000)
    put64(buf, 32, 64)
    put64(buf, 40, e_shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, e_phnum, 64, e_shnum, 0)
    return buf


def _mk_pe_skeleton(
    *,
    num_sections: int = 1,
    section_payload: bytes = b"",
    extra_dirs: dict[int, tuple[int, int]] | None = None,
    sec_chars: int = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
) -> bytes:
    header_size = 0x400
    payload_padded = section_payload.ljust(max(align_up(len(section_payload), 0x200), 0x200), b"\x00")
    buf = bytearray(header_size + len(payload_padded))
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, num_sections)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    put32(buf, 0x9C, 0x200)
    put32(buf, 0xA8, 0x1000)
    put32(buf, 0xAC, 0x1000)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, 0x2000)
    put32(buf, 0xD4, header_size)
    struct.pack_into("<H", buf, 0xDC, 3)
    put32(buf, 0x104, 16)
    if extra_dirs:
        for idx, (rva, sz) in extra_dirs.items():
            put32(buf, 0x108 + idx * 8, rva)
            put32(buf, 0x10C + idx * 8, sz)
    if num_sections == 1:
        struct.pack_into("<8sIIII", buf, 0x188, b".rdata\x00\x00", max(len(section_payload), 16), 0x1000, len(payload_padded), header_size)
        put32(buf, 0x188 + 36, sec_chars)
    buf[header_size : header_size + len(payload_padded)] = payload_padded
    return bytes(buf)


def build_malformed_corpus(corpus_dir: Path) -> dict[str, dict[str, Any]]:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}

    # 1. Truncated ELF64 header (32 bytes < 64)
    files["elf_truncated_ehdr.bin"] = b"\x7fELF\x02\x01\x01" + b"\x00" * 25

    # 2. Crafted e_phnum / e_shnum overflow
    b = _mk_elf_hdr(e_phnum=0xFFFF, e_shnum=0xFFFF, e_shoff=0x100)
    files["elf_huge_phnum.bin"] = bytes(b) + b"\x00" * 64

    # 3. Overlapping PT_LOAD segments
    b = _mk_elf_hdr(e_phnum=2, e_shnum=0, e_shoff=0)
    b.extend(b"\x00" * (2 * 56))
    elf_phdr(b, 0, PT_LOAD, PF_R | PF_X, 0x100, 0x401000, 0x100, 0x2000)
    elf_phdr(b, 1, PT_LOAD, PF_R | PF_W, 0x120, 0x401800, 0x100, 0x2000)
    b.extend(b"\x90" * 0x100)
    files["elf_overlapping_pt_load.bin"] = bytes(b)

    # 4. Oversized / corrupt .rela section
    b = _mk_elf_hdr(e_phnum=1, e_shnum=3, e_shoff=0x100)
    b.extend(b"\x00" * (0x200 - len(b)))
    elf_phdr(b, 0, PT_LOAD, PF_R | PF_X, 0x1C0, 0x401000, 0x40, 0x40)
    elf_shdr(b, 0x100, 1, 0, SHT_RELA, SHF_ALLOC, 0x401000, 0x1C0, 0xFFFF_FFFF_0000_0018, 2, 0, 8, 24)
    elf_shdr(b, 0x100, 2, 0, SHT_STRTAB, 0, 0, 0x1C0, 0x10, 0, 0, 1, 0)
    files["elf_rela_overflow.bin"] = bytes(b)

    # 5. .eh_frame LEB128 bomb (unterminated continuation bytes 0x80)
    b = _mk_elf_hdr(e_phnum=2, e_shnum=3, e_shoff=0x100)
    b.extend(b"\x00" * (0x280 - len(b)))
    eh_blob = bytearray(0x80)
    eh_blob[0:4] = bytes([1, 0x1B, 0x03, 0x3B])
    put_i32(eh_blob, 4, 16)
    put32(eh_blob, 8, 1)
    put_i32(eh_blob, 12, 0x100)
    put_i32(eh_blob, 16, 20)
    # CIE with unterminated LEB128 bomb (all 0x80 bytes)
    put32(eh_blob, 20, 64)
    put32(eh_blob, 24, 0)
    eh_blob[28] = 1
    eh_blob[29:32] = b"zR\x00"
    eh_blob[32:88] = b"\x80" * 56
    elf_phdr(b, 0, PT_LOAD, PF_R, 0x1C0, 0x401000, len(eh_blob), len(eh_blob))
    elf_phdr(b, 1, PT_GNU_EH_FRAME, PF_R, 0x1C0, 0x401000, 20, 20)
    elf_shdr(b, 0x100, 1, 1, SHT_PROGBITS, SHF_ALLOC, 0x401000, 0x1C0, len(eh_blob), 0, 0, 4, 0)
    elf_shdr(b, 0x100, 2, 1, SHT_STRTAB, 0, 0, 0x240, 16, 0, 0, 1, 0)
    b[0x1C0 : 0x1C0 + len(eh_blob)] = eh_blob
    b[0x240:0x24b] = b"\x00.eh_frame\x00"
    struct.pack_into("<H", b, 62, 2)  # e_shstrndx
    files["elf_eh_frame_leb_bomb.bin"] = bytes(b)

    # 6. Corrupt DWARF (.debug_info / .debug_abbrev with circular/huge counts)
    b = _mk_elf_hdr(e_phnum=1, e_shnum=4, e_shoff=0x100)
    b.extend(b"\x00" * (0x300 - len(b)))
    elf_phdr(b, 0, PT_LOAD, PF_R | PF_X, 0x200, 0x401000, 0x20, 0x20)
    shstr = b"\x00.debug_info\x00.debug_abbrev\x00.shstrtab\x00"
    b[0x280 : 0x280 + len(shstr)] = shstr
    # .debug_info: length=0xFFFFFFFF, DWARF64 length huge
    b[0x220:0x240] = struct.pack("<IQI", 0xFFFF_FFFF, 0xFFFF_FFFF_FFFF_FF00, 5) + b"\x01" * 16
    # .debug_abbrev: circular/huge LEB128 attribute counts
    b[0x240:0x260] = b"\x01\x11\x01" + b"\xff\xff\xff\xff\x0f" * 5 + b"\x00" * 4
    elf_shdr(b, 0x100, 1, 1, SHT_PROGBITS, 0, 0, 0x220, 0x20, 0, 0, 1, 0)
    elf_shdr(b, 0x100, 2, 13, SHT_PROGBITS, 0, 0, 0x240, 0x20, 0, 0, 1, 0)
    elf_shdr(b, 0x100, 3, 27, SHT_STRTAB, 0, 0, 0x280, len(shstr), 0, 0, 1, 0)
    struct.pack_into("<H", b, 62, 3)
    files["elf_dwarf_corrupt.bin"] = bytes(b)

    # 7. Truncated DOS header
    files["pe_truncated_dos.bin"] = b"MZ" + b"\x00" * 20

    # 8. PE claiming > 96 sections (e.g., 200)
    files["pe_too_many_sections.bin"] = _mk_pe_skeleton(num_sections=200)

    # 9. PE import amplification bomb: 64 DLL descriptors all pointing to the same valid thunk array!
    rdata = bytearray()
    n_dlls = 64
    n_thunks = 12
    imp_desc_rva = 0x1000
    rdata.extend(b"\x00" * ((n_dlls + 1) * 20))
    dll_rva = 0x1000 + len(rdata)
    rdata.extend(b"evil.dll\x00\x00")
    hn_rvas: list[int] = []
    for i in range(n_thunks):
        hn_rvas.append(0x1000 + len(rdata))
        rdata.extend(b"\x00\x00" + f"fn_{i:02d}".encode("ascii") + b"\x00\x00")
    rdata.extend(b"\x00" * (align_up(len(rdata), 8) - len(rdata)))
    ilt_rva = 0x1000 + len(rdata)
    for hrva in hn_rvas:
        rdata.extend(struct.pack("<Q", hrva))
    rdata.extend(struct.pack("<Q", 0))
    for d in range(n_dlls):
        struct.pack_into("<IIIII", rdata, d * 20, ilt_rva, 0, 0, dll_rva, ilt_rva)
    files["pe_import_amplification.bin"] = _mk_pe_skeleton(
        num_sections=1,
        section_payload=bytes(rdata),
        extra_dirs={IMAGE_DIRECTORY_ENTRY_IMPORT: (imp_desc_rva, (n_dlls + 1) * 20)},
    )

    # 10. PE with corrupt RSDS CodeView debug directory
    dbg_payload = bytearray(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 0xFFFF_FFFF, 0x101C, 0x1C))
    dbg_payload.extend(b"RSDS" + b"\xaa" * 16 + struct.pack("<I", 0x7FFF_FFFF) + b"corrupt.pdb\x00")
    files["pe_corrupt_rsds.bin"] = _mk_pe_skeleton(
        num_sections=1,
        section_payload=bytes(dbg_payload),
        extra_dirs={IMAGE_DIRECTORY_ENTRY_DEBUG: (0x1000, 28)},
    )

    # 11. Corrupt MSF7 PDB (out-of-bounds block indices / huge stream count)
    pdb = bytearray(512)
    magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    pdb[0 : len(magic)] = magic
    struct.pack_into("<IIIIII", pdb, 32, 4096, 1, 2, 0xFFFF_FFFF, 0, 999999)
    files["pdb_corrupt_msf7.bin"] = bytes(pdb)

    # 12. Malformed provider manifest JSON
    files["json_bad_manifest.json"] = json.dumps({
        "id": "../escape",
        "version": "9.9.9",
        "world": "revium:wrong/world@0.0.1",
        "capability": "arbitrary_fs",
        "sha256": "not-a-sha256",
        "max_rows": 99999999,
    }, indent=2).encode("utf-8")

    # 13. Malformed view JSON (invalid schema + forged parent)
    files["json_bad_view.json"] = json.dumps({
        "schema": "revium.wrong/99",
        "snapshot": "deadbeef",
        "records": [{"id": "x:0", "kind": "partial_pseudocode", "parents": ["insn:bad"], "text": "x"}],
    }, indent=2).encode("utf-8")

    # 14. JSON containing ANSI escapes and control characters
    files["json_control_chars.json"] = json.dumps({
        "schema": "revium.exchange/1",
        "note": "hello \u001b[31mINJECT\u001b[0m \u0007\u0000 world",
        "entries": [],
    }, ensure_ascii=False, indent=2).encode("utf-8")

    meta: dict[str, dict[str, Any]] = {}
    for name, data in files.items():
        assert len(data) <= MAX_CORPUS_BYTES, f"corpus file {name} exceeded 4 KiB: {len(data)}"
        (corpus_dir / name).write_bytes(data)
        meta[name] = {"size_bytes": len(data), "sha256": sha256_bytes(data)}
    return meta


# ---------------------------------------------------------------------------
# Provider Fixtures (matching sdk/provider.wit)
# ---------------------------------------------------------------------------

def build_provider_fixtures(out_dir: Path) -> dict[str, Any]:
    sdk_dir = SCRIPT_DIR.parent.parent / "sdk"
    valid_dir = out_dir / "provider_valid"
    imp_dir = out_dir / "provider_invalid_import"
    tamper_dir = out_dir / "provider_tampered_digest"
    for d in (valid_dir, imp_dir, tamper_dir):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Valid provider (copy of sdk/origins.wat with fresh manifest)
    src_wat = sdk_dir / "origins.wat"
    wat_bytes = src_wat.read_bytes()
    wat_sha = sha256_bytes(wat_bytes)
    (valid_dir / "origins.wat").write_bytes(wat_bytes)
    valid_manifest = {
        "id": "r41813.origins.valid",
        "version": "0.1.0",
        "world": "revium:analysis/provider@0.1.0",
        "license": "Apache-2.0",
        "capability": "origins",
        "sha256": wat_sha,
        "deterministic": True,
        "max_rows": 4096,
    }
    (valid_dir / "origins.json").write_text(json.dumps(valid_manifest, indent=2) + "\n", encoding="utf-8")

    # 2. Invalid provider requesting forbidden host import
    bad_wat = (
        '(component\n'
        '  (core module $guest\n'
        '    (import "env" "leak" (func $leak))\n'
        '    (memory (export "memory") 1 1)\n'
        '    (func (export "alloc") (param i32 i32 i32 i32) (result i32) i32.const 16)\n'
        '    (func (export "classify") (param i32 i32) (result i32) i32.const 0))\n'
        '  (core instance $i (instantiate $guest (with "env" (instance (export "leak" (func $leak))))))\n'
        '  (func (export "classify") (param "rows" (list u32)) (result (list u32))\n'
        '    (canon lift (core func $i "classify") (memory (core memory $i "memory")) (realloc (core func $i "alloc")))))\n'
    ).encode("utf-8")
    (imp_dir / "bad_import.wat").write_bytes(bad_wat)
    imp_manifest = {
        "id": "r41813.origins.import",
        "version": "0.1.0",
        "world": "revium:analysis/provider@0.1.0",
        "license": "Apache-2.0",
        "capability": "origins",
        "sha256": sha256_bytes(bad_wat),
        "deterministic": True,
        "max_rows": 4096,
    }
    (imp_dir / "bad_import.json").write_text(json.dumps(imp_manifest, indent=2) + "\n", encoding="utf-8")

    # 3. Tampered digest provider
    (tamper_dir / "tampered.wat").write_bytes(wat_bytes)
    tamper_manifest = dict(valid_manifest, id="r41813.origins.tampered", sha256="0" * 64)
    (tamper_dir / "tampered.json").write_text(json.dumps(tamper_manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "valid_manifest": "provider_valid/origins.json",
        "invalid_import_manifest": "provider_invalid_import/bad_import.json",
        "tampered_digest_manifest": "provider_tampered_digest/tampered.json",
        "valid_wat_sha256": wat_sha,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.13 fixtures and minimized malformed corpus.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--corpus-dir", type=Path, default=DEFAULT_CORPUS_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    corpus_meta = build_malformed_corpus(args.corpus_dir)

    elf_plain_bytes, elf_plain_meta = build_clean_elf()
    (args.out_dir / "elf_plain.bin").write_bytes(elf_plain_bytes)

    pe_plain_bytes, pe_plain_meta = build_clean_pe()
    (args.out_dir / "pe_plain.bin").write_bytes(pe_plain_bytes)

    elf_ctrl_bytes, elf_ctrl_meta = build_clean_elf(
        sym_names=("sym_\x1b[31mINJECT\x1b[0m", "ctrl_\x07bell", "caller_fn")
    )
    (args.out_dir / "elf_control_sym.bin").write_bytes(elf_ctrl_bytes)

    elf_sparse_bytes, elf_sparse_meta = build_clean_elf(sparse_size=SPARSE_FILE_SIZE)
    (args.out_dir / "elf_sparse_65m.bin").write_bytes(elf_sparse_bytes)

    bad_exchange = '{"schema":"revium.exchange/1","snapshot":"bad","edits":[not-json'
    (args.out_dir / "bad_exchange.json").write_text(bad_exchange, encoding="utf-8")

    providers_meta = build_provider_fixtures(args.out_dir)

    ref: dict[str, Any] = {
        "suite": "r4.18.13",
        "frozen_contract": {
            "sandbox_check_schema": "revium.sandbox_check/1",
            "required_checks": [
                "fs_read_denied",
                "fs_write_denied",
                "net_tcp_denied",
                "net_udp_denied",
                "spawn_denied",
                "env_cleared",
                "cwd_isolated",
                "memory_limit_enforced",
                "timeout_cleanup_enforced",
            ],
            "untested_hosts_required": ["macos-arm64"],
            "stats_enforced_token": "sandbox=enforced",
            "stats_dev_token": "sandbox=unsandboxed_dev",
            "dev_flag": "--allow-unsandboxed-dev",
            "dev_env": "REVIUM_ALLOW_UNSANDBOXED_DEV=1",
        },
        "fixtures": {
            "elf_plain": {"file": "elf_plain.bin", "sha256": sha256_bytes(elf_plain_bytes), **elf_plain_meta},
            "pe_plain": {"file": "pe_plain.bin", "sha256": sha256_bytes(pe_plain_bytes), **pe_plain_meta},
            "elf_control_sym": {"file": "elf_control_sym.bin", "sha256": sha256_bytes(elf_ctrl_bytes), **elf_ctrl_meta},
            "elf_sparse_65m": {"file": "elf_sparse_65m.bin", "sha256": sha256_bytes(elf_sparse_bytes), **elf_sparse_meta},
            "bad_exchange": {"file": "bad_exchange.json"},
        },
        "providers": providers_meta,
        "corpus": corpus_meta,
        "expected_llil_trace_summary": {
            "schema": "revium.llil_trace_summary/1",
            "matched_both": 11170,
            "both_concrete": 10627,
            "both_opaque": 7,
            "trace_concrete_llil_opaque": 142,
            "trace_opaque_llil_concrete": 394,
            "llil_only": 1239,
            "trace_only": 0,
            "r41811_vs_r41812_diffs": 0,
        },
        "expected_movsd_controls": {
            "schema": "revium.movsd_controls/1",
            "upper64_canary": "0xdeadbeefcafebabe",
            "min_vectors": 8,
            "min_positive_stores": 9,
            "min_sibling_controls": 6,
            "min_negative_controls": 9,
        },
    }

    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote reference: {args.reference}")

    print(f"Generated {len(corpus_meta)} malformed corpus files in {args.corpus_dir}")
    print(f"Generated fixtures in {args.out_dir} (elf_sparse_65m={len(elf_sparse_bytes)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
