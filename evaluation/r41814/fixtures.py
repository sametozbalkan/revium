#!/usr/bin/env python3
"""Deterministic generator for R4.18.14 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, non-executed ELF64 (SysV) and PE32+ (Win64) binaries into
`--out-dir` (default: `target/r41814-fixtures/`), and writes frozen ground-truth
metadata to `evaluation/r41814/reference.json` when `--write-reference` is set.

Control groups covered by generated fixtures:
  1. g1_movsd_shared_llil_elf_pe        — positive movsd [gpr64+disp], xmm stores (ELF64 + PE32+)
  2. g2_movsd_siblings_and_negatives    — sibling forms + negative/RO/dyn/prefix/VEX/unclosed
  3. g3_fp_return_to_fp_arg_chain       — unverified callee -> exp@plt -> consumer + forwarder
  4. g4_tail_call_forwarded_unknown     — sibling tail-jump wrappers (ELF64 + PE32+)
  5. g5_void_vs_value_returning         — void ptr lookalike vs pure arith vs true void vs callers
  6. g6_mixed_fp_int_sysv_and_win64     — mixed int+FP, sparse xmm1, Win64 live-in & ambiguous slot 0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41814-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_ANALYSIS_VERSION = 22
EXPECTED_SCHEMA_VERSION = 5

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400

# ELF constants
ET_EXEC = 2
EM_X86_64 = 62
EV_CURRENT = 1
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_EH_FRAME = 0x6474E550
PF_X = 1
PF_W = 2
PF_R = 4

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

SHF_WRITE = 1
SHF_ALLOC = 2
SHF_EXECINSTR = 4

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_PLTREL = 20
DT_JMPREL = 23

R_X86_64_JUMP_SLOT = 7
STB_GLOBAL = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000
IMAGE_SCN_MEM_WRITE = 0x8000_0000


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


def pack_strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode("ascii") + b"\x00")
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


def cet_plt_thunk(thunk_va: int, slot_va: int) -> bytes:
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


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


class Asm:
    """Minimal x86-64 assembler with rel32 / RIP-relative fixups."""

    def __init__(self, base_va: int) -> None:
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str | int, int]] = []

    def va(self) -> int:
        return self.base_va + len(self.buf)

    def align(self, boundary: int = 16) -> None:
        pad = align_up(len(self.buf), boundary) - len(self.buf)
        if pad:
            self.buf.extend(b"\x90" * pad)

    def label(self, name: str) -> int:
        self.labels[name] = self.va()
        return self.labels[name]

    def emit(self, data: bytes) -> int:
        at = self.va()
        self.buf.extend(data)
        return at

    def _rel32(self, op: bytes, target: str | int) -> int:
        at = self.va()
        self.buf.extend(op)
        patch = len(self.buf)
        self.buf.extend(b"\x00\x00\x00\x00")
        self.fixups.append((patch, target, self.va()))
        return at

    def call(self, target: str | int) -> int:
        return self._rel32(b"\xe8", target)

    def jmp(self, target: str | int) -> int:
        return self._rel32(b"\xe9", target)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel32(b"\x48\x8d\x3d", target_va)

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel32(b"\x48\x8d\x0d", target_va)

    def movsd_rip_xmm0(self, target_va: int) -> int:
        return self._rel32(b"\xf2\x0f\x11\x05", target_va)

    def finalize(self) -> bytes:
        for patch, target, next_va in self.fixups:
            tva = self.labels[target] if isinstance(target, str) else target
            disp = tva - next_va
            if not (-(1 << 31) <= disp < (1 << 31)):
                raise ValueError(f"rel32 overflow for {target}: {disp}")
            struct.pack_into("<i", self.buf, patch, disp)
        return bytes(self.buf)


def build_elf_image(
    *,
    plt_names: list[str] | None = None,
    rodata_payload: bytes = b"revium-r41814-rodata\x00",
    data_payload: bytes = b"",
    code_builder: Any,
    needed: tuple[str, ...] = ("libm.so.6", "libc.so.6"),
) -> tuple[bytes, dict[str, Any]]:
    plt_names = plt_names or []
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
    rx_span = 0x1000
    rw_file, rw_va = rx_file + rx_span, rx_va + rx_span

    plt_stride = 16
    plt_area_size = align_up(max(len(plt_names) * plt_stride, 0x10), 0x100) if plt_names else 0
    plt_sec_va = rx_va
    text_va = rx_va + plt_area_size

    data_va = rw_va
    data_bytes = data_payload or (b"\x00" * 16)
    data_aligned = align_up(len(data_bytes), 16)
    dynamic_va = rw_va + data_aligned
    got_plt_va = dynamic_va + 0x100 if plt_names else dynamic_va
    got_size = 8 * (3 + len(plt_names)) if plt_names else 0

    plt_slots: dict[str, int] = {}
    plt_thunks: dict[str, int] = {}
    plt_sec = bytearray()
    for i, name in enumerate(plt_names):
        slot_va = got_plt_va + 24 + i * 8
        thunk_va = plt_sec_va + i * plt_stride
        plt_slots[name] = slot_va
        plt_thunks[name] = thunk_va
        plt_sec.extend(cet_plt_thunk(thunk_va, slot_va))

    code, entry_va, fdes, symbols, meta = code_builder(text_va, plt_thunks, ro_va, data_va)
    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text exceeded 4 KiB: {rx_size:#x}"

    ro_blob = bytearray(rodata_payload)
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, ro_va, ro_file, len(rodata_payload), 0, 0, 16, 0),
    ]
    dyn_entries: list[tuple[int, int]] = []
    dynstr_sec_idx = 0

    if plt_names:
        ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
        dyn_names = list(needed) + list(plt_names)
        dynstr, dstr_off = pack_strtab(dyn_names)
        dynsym_entries = [b"\x00" * 24]
        sym_idx: dict[str, int] = {}
        for idx, name in enumerate(plt_names, start=1):
            dynsym_entries.append(struct.pack("<IBBHQQ", dstr_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, 0, 0, 0))
            sym_idx[name] = idx
        dynsym = b"".join(dynsym_entries)
        rela_plt = b"".join(
            struct.pack("<QQq", plt_slots[name], (sym_idx[name] << 32) | R_X86_64_JUMP_SLOT, 0)
            for name in plt_names
        )

        dynsym_off = len(ro_blob)
        ro_blob.extend(dynsym)
        dynstr_off = len(ro_blob)
        ro_blob.extend(dynstr)
        ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
        rela_plt_off = len(ro_blob)
        ro_blob.extend(rela_plt)

        dynsym_va = ro_va + dynsym_off
        dynstr_va = ro_va + dynstr_off
        rela_plt_va = ro_va + rela_plt_off

        dynsym_sec_idx = len(sections) + 1
        dynstr_sec_idx = dynsym_sec_idx + 1
        sections.append((".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_va, ro_file + dynsym_off, len(dynsym), dynstr_sec_idx, 1, 8, 24))
        sections.append((".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_va, ro_file + dynstr_off, len(dynstr), 0, 0, 1, 0))
        sections.append((".rela.plt", SHT_RELA, SHF_ALLOC, rela_plt_va, ro_file + rela_plt_off, len(rela_plt), dynsym_sec_idx, 0, 8, 24))

        dyn_entries.extend((DT_NEEDED, dstr_off[lib]) for lib in needed)
        dyn_entries.extend([
            (DT_STRTAB, dynstr_va),
            (DT_STRSZ, len(dynstr)),
            (DT_SYMTAB, dynsym_va),
            (DT_SYMENT, 24),
            (DT_JMPREL, rela_plt_va),
            (DT_PLTRELSZ, len(rela_plt)),
            (DT_PLTREL, 7),
            (DT_PLTGOT, got_plt_va),
            (DT_NULL, 0),
        ])

    ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
    eh_off = len(ro_blob)
    eh_va = ro_va + eh_off
    eh_bytes, eh_hdr_len = build_eh_frame_blob(eh_va, fdes)
    ro_blob.extend(eh_bytes)
    eh_file_off = ro_file + eh_off
    cie_off = align_up(eh_hdr_len, 4)
    sections.append((".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, eh_va, eh_file_off, eh_hdr_len, 0, 0, 4, 0))
    sections.append((".eh_frame", SHT_PROGBITS, SHF_ALLOC, eh_va + cie_off, eh_file_off + cie_off, len(eh_bytes) - cie_off, 0, 0, 4, 0))
    assert len(ro_blob) <= ro_span, f"RO segment exceeded 4 KiB: {len(ro_blob):#x}"

    blobs: list[tuple[int, bytes]] = [(ro_file, bytes(ro_blob))]
    if plt_names:
        sections.append((".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16))
        blobs.append((rx_file, bytes(plt_sec)))

    text_sec_idx = len(sections) + 1
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + plt_area_size, len(code), 0, 0, 16, 0))
    blobs.append((rx_file + plt_area_size, code))

    rw_buf = bytearray(data_bytes)
    sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file, len(data_bytes), 0, 0, 16, 0))
    dynamic_bytes = b""
    if plt_names:
        rw_buf.extend(b"\x00" * (data_aligned - len(rw_buf)))
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        needed_rw = (got_plt_va - rw_va) + got_size
        if len(rw_buf) < needed_rw:
            rw_buf.extend(b"\x00" * (needed_rw - len(rw_buf)))
        dyn_off = dynamic_va - rw_va
        rw_buf[dyn_off : dyn_off + len(dynamic_bytes)] = dynamic_bytes
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file + dyn_off, len(dynamic_bytes), dynstr_sec_idx, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))
    blobs.append((rw_file, bytes(rw_buf)))

    cur_file = align_up(rw_file + len(rw_buf), 16)
    strtab, str_off = pack_strtab([s[0] for s in symbols])
    symtab = bytearray(24)
    for name, va, size in symbols:
        symtab.extend(struct.pack("<IBBHQQ", str_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, text_sec_idx, va, size))
    sym_file = cur_file
    str_file = sym_file + align_up(len(symtab), 16)
    str_idx = len(sections) + 2
    sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(symtab), str_idx, 1, 8, 24))
    sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(strtab), 0, 0, 1, 0))
    blobs.append((sym_file, bytes(symtab)))
    blobs.append((str_file, strtab))
    cur_file = align_up(str_file + len(strtab), 16)

    shstr, sh_map = pack_strtab([s[0] for s in sections] + [".shstrtab"])
    shstr_file = cur_file
    shstr_idx = len(sections) + 1
    blobs.append((shstr_file, shstr))
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))

    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64

    phdrs: list[tuple[int, int, int, int, int, int, int]] = [
        (PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob), 0x1000),
        (PT_LOAD, PF_R | PF_X, rx_file, rx_va, rx_size, rx_size, 0x1000),
        (PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_buf), len(rw_buf), 0x1000),
    ]
    if plt_names:
        phdrs.append((PT_DYNAMIC, PF_R | PF_W, rw_file + (dynamic_va - rw_va), dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8))
    phdrs.append((PT_GNU_EH_FRAME, PF_R, eh_file_off, eh_va, eh_hdr_len, eh_hdr_len, 4))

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

    return bytes(buf), {"meta": meta, "plt_thunks": {k: hex(v) for k, v in plt_thunks.items()}, "rodata_va": ro_va}


def build_pe_image(*, code_builder: Any) -> tuple[bytes, dict[str, Any]]:
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x1000
    rdata_va = PE_IMAGE_BASE + rdata_rva

    code, entry_va, pdata_vas, meta = code_builder(text_va, rdata_va)
    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 1 page"

    rdata = bytearray(b"revium-r41814-pe\x00\x00\x00\x00")
    sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
    unwind_rva = rdata_rva + len(rdata)
    rdata.extend(b"\x01\x00\x00\x00")
    pdata_off = align_up(len(rdata), 4)
    rdata.extend(b"\x00" * (pdata_off - len(rdata)))
    pdata_rva = rdata_rva + pdata_off
    for begin_va, end_va in sorted_pdata:
        rdata.extend(struct.pack("<III", begin_va - PE_IMAGE_BASE, end_va - PE_IMAGE_BASE, unwind_rva))
    pdata_size = len(sorted_pdata) * 12
    rdata_raw = align_up(len(rdata), 0x200)
    rdata_file = PE_TEXT_FILE + text_raw

    buf = bytearray(rdata_file + rdata_raw)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, 2)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    put32(buf, 0x9C, text_raw)
    put32(buf, 0xA8, entry_rva)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, align_up(rdata_rva + len(rdata), 0x1000))
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)
    put32(buf, 0x108 + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, pdata_rva)
    put32(buf, 0x10C + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, pdata_size)

    struct.pack_into("<8sIIII", buf, 0x188, b".text\x00\x00\x00", text_vsize, PE_TEXT_RVA, text_raw, PE_TEXT_FILE)
    put32(buf, 0x188 + 36, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)
    struct.pack_into("<8sIIII", buf, 0x188 + 40, b".rdata\x00\x00", len(rdata), rdata_rva, rdata_raw, rdata_file)
    put32(buf, 0x188 + 40 + 36, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)

    buf[PE_TEXT_FILE : PE_TEXT_FILE + len(code)] = code
    buf[rdata_file : rdata_file + len(rdata)] = rdata
    return bytes(buf), {"meta": meta, "rdata_va": rdata_va}


def _add_fn(a: Asm, name: str, body: Any, fdes: list[tuple[int, int]], syms: list[tuple[str, int, int]]) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    extra = body()
    size = a.va() - start
    fdes.append((start, size))
    syms.append((name, start, size))
    info: dict[str, Any] = {"va": start, "va_hex": hex(start), "size": size}
    if isinstance(extra, dict):
        info.update(extra)
    return info


def _add_pe_fn(a: Asm, name: str, body: Any, pdata: list[tuple[int, int]]) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    extra = body()
    end = a.va()
    pdata.append((start, end))
    info: dict[str, Any] = {"va": start, "va_hex": hex(start), "size": end - start}
    if isinstance(extra, dict):
        info.update(extra)
    return info


# ---------------------------------------------------------------------------
# Fixture Builders
# ---------------------------------------------------------------------------

def build_g1_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        fns["store_rdi_xmm0"] = _add_fn(a, "store_rdi_xmm0", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x07")), a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 0, "disp": 0, "trace_kind": "FloatFieldStore"}
        )[2], fdes, syms)

        fns["store_rax_neg10_xmm0"] = _add_fn(a, "store_rax_neg10_xmm0", lambda: (
            a.emit(b"\xf3\x0f\x1e\xfa"),          # endbr64
            a.emit(b"\x48\x8b\x47\x10"),          # mov rax, [rdi+0x10]
            a.emit(b"\xc6\x40\x08\x13"),          # mov byte ptr [rax+8], 0x13
            a.emit(b"\x48\x83\xc0\x10"),          # add rax, 0x10
            (insn := a.emit(b"\xf2\x0f\x11\x40\xf0")),  # movsd [rax-0x10], xmm0
            a.emit(b"\x48\x89\x47\x10"),          # mov [rdi+0x10], rax
            a.emit(b"\xc3"),                      # ret
            {"movsd_va": insn, "src_xmm": 0, "disp": -16, "trace_kind": "FloatFieldStore"}
        )[7], fdes, syms)

        fns["store_r8_disp100_xmm10"] = _add_fn(a, "store_r8_disp100_xmm10", lambda: (
            (insn := a.emit(b"\xf2\x45\x0f\x11\x90\x00\x01\x00\x00")),  # movsd [r8+0x100], xmm10
            a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 10, "disp": 0x100, "trace_kind": "FloatFieldStore"}
        )[2], fdes, syms)

        fns["store_rsp_neg10_xmm0"] = _add_fn(a, "store_rsp_neg10_xmm0", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x44\x24\xf0")),  # movsd [rsp-0x10], xmm0 (ELF64 red-zone)
            a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 0, "disp": -16, "trace_kind": "FloatStoreStack"}
        )[2], fdes, syms)

        fns["store_rbp_neg10_xmm0"] = _add_fn(a, "store_rbp_neg10_xmm0", lambda: (
            a.emit(b"\x55"),                      # push rbp
            a.emit(b"\x48\x89\xe5"),              # mov rbp, rsp
            a.emit(b"\x48\x83\xec\x10"),          # sub rsp, 0x10
            (insn := a.emit(b"\xf2\x0f\x11\x45\xf0")),  # movsd [rbp-0x10], xmm0
            a.emit(b"\x48\x83\xc4\x10"),          # add rsp, 0x10
            a.emit(b"\x5d"),                      # pop rbp
            a.emit(b"\xc3"),                      # ret
            {"movsd_va": insn, "src_xmm": 0, "disp": -16, "trace_kind": "FloatStoreStack"}
        )[7], fdes, syms)

        def _caller() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            site = a.call("store_rdi_xmm0")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"call_site": site, "callee_va": fns["store_rdi_xmm0"]["va"]}

        fns["call_movsd_callee"] = _add_fn(a, "call_movsd_callee", _caller, fdes, syms)
        return a.finalize(), fns["call_movsd_callee"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g1_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        fns["store_rcx_xmm15"] = _add_pe_fn(a, "store_rcx_xmm15", lambda: (
            (insn := a.emit(b"\xf2\x44\x0f\x11\x39")),  # movsd [rcx], xmm15
            a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 15, "disp": 0, "trace_kind": "FloatFieldStore"}
        )[2], pdata)

        fns["store_rcx_xmm0"] = _add_pe_fn(a, "store_rcx_xmm0", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x01")),  # movsd [rcx], xmm0
            a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 0, "disp": 0, "trace_kind": "FloatFieldStore"}
        )[2], pdata)

        fns["store_rbp_neg10_xmm0"] = _add_pe_fn(a, "store_rbp_neg10_xmm0", lambda: (
            a.emit(b"\x55"),
            a.emit(b"\x48\x89\xe5"),
            a.emit(b"\x48\x83\xec\x20"),
            (insn := a.emit(b"\xf2\x0f\x11\x45\xf0")),  # movsd [rbp-0x10], xmm0
            a.emit(b"\x48\x83\xc4\x20"),
            a.emit(b"\x5d"),
            a.emit(b"\xc3"),
            {"movsd_va": insn, "src_xmm": 0, "disp": -16, "trace_kind": "FloatStoreStack"}
        )[7], pdata)

        def _caller() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            site = a.call("store_rcx_xmm0")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"call_site": site, "callee_va": fns["store_rcx_xmm0"]["va"]}

        fns["call_movsd_callee"] = _add_pe_fn(a, "call_movsd_callee", _caller, pdata)
        return a.finalize(), fns["call_movsd_callee"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def build_g2_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], ro_va: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        # Siblings: MUST remain OpaqueEffect(Unsupported) in LLIL
        fns["sib_load_xmm0_rdi"] = _add_fn(a, "sib_load_xmm0_rdi", lambda: (
            (insn := a.emit(b"\xf2\x0f\x10\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["sib_reg_xmm0_xmm1"] = _add_fn(a, "sib_reg_xmm0_xmm1", lambda: (
            (insn := a.emit(b"\xf2\x0f\x10\xc1")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["sib_movss_rdi_xmm0"] = _add_fn(a, "sib_movss_rdi_xmm0", lambda: (
            (insn := a.emit(b"\xf3\x0f\x11\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["sib_movapd_rdi_xmm0"] = _add_fn(a, "sib_movapd_rdi_xmm0", lambda: (
            (insn := a.emit(b"\x66\x0f\x29\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)

        # Negatives: MUST NOT emit FloatStore (except unclosed [rsp+8], stateless in LLIL)
        fns["neg_dyn_index"] = _add_fn(a, "neg_dyn_index", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x04\xf7")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["neg_rip_rodata"] = _add_fn(a, "neg_rip_rodata", lambda: (
            (insn := a.movsd_rip_xmm0(ro_va)), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["neg_lea_rip_rodata"] = _add_fn(a, "neg_lea_rip_rodata", lambda: (
            a.lea_rdi_rip(ro_va), (insn := a.emit(b"\xf2\x0f\x11\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[3], fdes, syms)
        fns["neg_fs_segment"] = _add_fn(a, "neg_fs_segment", lambda: (
            (insn := a.emit(b"\x64\xf2\x0f\x11\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["neg_vex_vmovsd"] = _add_fn(a, "neg_vex_vmovsd", lambda: (
            (insn := a.emit(b"\xc5\xfb\x11\x07")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)
        fns["neg_unclosed_rsp_plus8"] = _add_fn(a, "neg_unclosed_rsp_plus8", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x44\x24\x08")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], fdes, syms)

        return a.finalize(), fns["sib_load_xmm0_rdi"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g2_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        fns["sib_load_xmm0_rcx"] = _add_pe_fn(a, "sib_load_xmm0_rcx", lambda: (
            (insn := a.emit(b"\xf2\x0f\x10\x01")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], pdata)
        fns["sib_movss_rcx_xmm0"] = _add_pe_fn(a, "sib_movss_rcx_xmm0", lambda: (
            (insn := a.emit(b"\xf3\x0f\x11\x01")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], pdata)
        fns["neg_dyn_index_pe"] = _add_pe_fn(a, "neg_dyn_index_pe", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x04\xd1")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], pdata)
        fns["neg_rip_rdata_pe"] = _add_pe_fn(a, "neg_rip_rdata_pe", lambda: (
            (insn := a.movsd_rip_xmm0(rdata_va)), a.emit(b"\xc3"), {"target_va": insn}
        )[2], pdata)
        fns["neg_unclosed_rsp_plus8_pe"] = _add_pe_fn(a, "neg_unclosed_rsp_plus8_pe", lambda: (
            (insn := a.emit(b"\xf2\x0f\x11\x44\x24\x08")), a.emit(b"\xc3"), {"target_va": insn}
        )[2], pdata)

        return a.finalize(), fns["sib_load_xmm0_rcx"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def build_g3_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        exp_va = plt["exp"]

        # Unverified internal callee (contains movsd store -> Partial CallSummary)
        fns["produce_double"] = _add_fn(a, "produce_double", lambda: (
            a.emit(b"\x48\x89\x37"),              # mov [rdi], rsi
            a.emit(b"\xf2\x0f\x11\x47\x08"),      # movsd [rdi+8], xmm0
            a.emit(b"\xc3"),
            {}
        )[3], fdes, syms)

        fns["consume_double"] = _add_fn(a, "consume_double", lambda: (
            a.emit(b"\xf2\x0f\x11\x07"),          # movsd [rdi], xmm0
            a.emit(b"\xc3"),
            {}
        )[2], fdes, syms)

        def _chain() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")           # endbr64
            a.emit(b"\x48\x83\xec\x18")           # sub rsp, 0x18
            a.emit(b"\xbe\x01\x00\x00\x00")       # mov esi, 1
            a.emit(b"\x48\x89\x7c\x24\x08")       # mov [rsp+0x08], rdi
            s_prod = a.call("produce_double")
            s_exp = a.call(exp_va)
            a.emit(b"\x48\x8b\x7c\x24\x08")       # mov rdi, [rsp+0x08]
            s_cons = a.call("consume_double")
            a.emit(b"\xb8\x01\x00\x00\x00")       # mov eax, 1
            a.emit(b"\x48\x83\xc4\x18")           # add rsp, 0x18
            a.emit(b"\xc3")                       # ret
            return {
                "produce_site": s_prod,
                "produce_va": fns["produce_double"]["va"],
                "exp_site": s_exp,
                "exp_va": exp_va,
                "consume_site": s_cons,
                "consume_va": fns["consume_double"]["va"],
            }

        fns["math_exp_chain"] = _add_fn(a, "math_exp_chain", _chain, fdes, syms)

        def _fwd() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")           # endbr64
            a.emit(b"\x48\x83\xec\x08")           # sub rsp, 0x08
            s_exp = a.call(exp_va)
            a.emit(b"\x48\x83\xc4\x08")           # add rsp, 0x08
            a.emit(b"\xc3")                       # ret
            return {"exp_site": s_exp, "exp_va": exp_va}

        fns["forward_exp"] = _add_fn(a, "forward_exp", _fwd, fdes, syms)
        return a.finalize(), fns["math_exp_chain"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["exp"], code_builder=builder)


def build_g4_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        fns["tail_target"] = _add_fn(a, "tail_target", lambda: (
            a.emit(b"\xf2\x0f\x11\x07"),          # movsd [rdi], xmm0 (unverified barrier -> Partial summary)
            a.emit(b"\x8d\x04\x37"),              # lea eax, [rdi+rsi]
            a.emit(b"\x01\xd0"),                  # add eax, edx
            a.emit(b"\xc3"),                      # ret
            {}
        )[4], fdes, syms)

        def _wrap() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")           # endbr64
            site = a.jmp("tail_target")
            return {"tail_site": site, "target_va": fns["tail_target"]["va"]}

        fns["tail_wrapper"] = _add_fn(a, "tail_wrapper", _wrap, fdes, syms)
        return a.finalize(), fns["tail_wrapper"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g4_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        fns["tail_target_pe"] = _add_pe_fn(a, "tail_target_pe", lambda: (
            a.emit(b"\xf2\x0f\x11\x01"),          # movsd [rcx], xmm0 (unverified barrier -> Partial summary)
            a.emit(b"\x8d\x04\x11"),              # lea eax, [rcx+rdx]
            a.emit(b"\x44\x01\xc0"),              # add eax, r8d
            a.emit(b"\xc3"),                      # ret
            {}
        )[4], pdata)

        def _wrap() -> dict[str, Any]:
            site = a.jmp("tail_target_pe")
            return {"tail_site": site, "target_va": fns["tail_target_pe"]["va"]}

        fns["tail_wrapper_pe"] = _add_pe_fn(a, "tail_wrapper_pe", _wrap, pdata)
        return a.finalize(), fns["tail_wrapper_pe"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def build_g5_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        # (a) Void pointer-update lookalike (exact lua_pushnumber class)
        fns["void_ptr_lookalike"] = _add_fn(a, "void_ptr_lookalike", lambda: (
            a.emit(b"\xf3\x0f\x1e\xfa"),          # endbr64
            a.emit(b"\x48\x8b\x47\x10"),          # mov rax, [rdi+0x10]
            a.emit(b"\xc6\x40\x08\x13"),          # mov byte ptr [rax+8], 0x13
            a.emit(b"\x48\x83\xc0\x10"),          # add rax, 0x10
            a.emit(b"\xf2\x0f\x11\x40\xf0"),      # movsd [rax-0x10], xmm0
            a.emit(b"\x48\x89\x47\x10"),          # mov [rdi+0x10], rax
            a.emit(b"\xc3"),
            {}
        )[7], fdes, syms)

        # (b) Pure value-returning arithmetic function
        fns["pure_arith_ret"] = _add_fn(a, "pure_arith_ret", lambda: (
            a.emit(b"\x8d\x04\x77"),              # lea eax, [rdi+rsi*2]
            a.emit(b"\xc3"),
            {}
        )[2], fdes, syms)

        # (c) True void function (no write to rax/xmm0)
        fns["true_void_fn"] = _add_fn(a, "true_void_fn", lambda: (
            a.emit(b"\x89\x37"),                  # mov [rdi], esi
            a.emit(b"\xc3"),
            {}
        )[2], fdes, syms)

        # (d) VerifiedSummary leaf vs unverified internal callee
        fns["verified_leaf"] = _add_fn(a, "verified_leaf", lambda: (
            a.emit(b"\x89\xf8"),                  # mov eax, edi
            a.emit(b"\x01\xf0"),                  # add eax, esi
            a.emit(b"\xc3"),
            {}
        )[3], fdes, syms)

        fns["unverified_callee"] = _add_fn(a, "unverified_callee", lambda: (
            a.emit(b"\xf2\x0f\x11\x07"),          # movsd [rdi], xmm0
            a.emit(b"\x89\xf8"),                  # mov eax, edi
            a.emit(b"\xc3"),
            {}
        )[3], fdes, syms)

        def _caller() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")           # sub rsp, 0x18
            a.emit(b"\x48\x89\x7c\x24\x08")       # mov [rsp+0x08], rdi
            s_ver = a.call("verified_leaf")       # rax IS consumed below
            a.emit(b"\x89\x44\x24\x10")           # mov [rsp+0x10], eax
            a.emit(b"\x48\x8b\x7c\x24\x08")       # mov rdi, [rsp+0x08]
            s_unv = a.call("unverified_callee")   # rax is IGNORED below
            a.emit(b"\x8b\x44\x24\x10")           # mov eax, [rsp+0x10]
            a.emit(b"\x48\x83\xc4\x18")           # add rsp, 0x18
            a.emit(b"\xc3")
            return {
                "verified_site": s_ver,
                "verified_va": fns["verified_leaf"]["va"],
                "unverified_site": s_unv,
                "unverified_va": fns["unverified_callee"]["va"],
            }

        fns["caller_verified_and_unverified"] = _add_fn(a, "caller_verified_and_unverified", _caller, fdes, syms)
        return a.finalize(), fns["caller_verified_and_unverified"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g5_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        fns["void_ptr_lookalike_pe"] = _add_pe_fn(a, "void_ptr_lookalike_pe", lambda: (
            a.emit(b"\x48\x8b\x41\x10"),          # mov rax, [rcx+0x10]
            a.emit(b"\xc6\x40\x08\x13"),          # mov byte ptr [rax+8], 0x13
            a.emit(b"\x48\x83\xc0\x10"),          # add rax, 0x10
            a.emit(b"\xf2\x0f\x11\x40\xf0"),      # movsd [rax-0x10], xmm0
            a.emit(b"\x48\x89\x41\x10"),          # mov [rcx+0x10], rax
            a.emit(b"\xc3"),
            {}
        )[6], pdata)

        fns["pure_arith_ret_pe"] = _add_pe_fn(a, "pure_arith_ret_pe", lambda: (
            a.emit(b"\x8d\x04\x51"),              # lea eax, [rcx+rdx*2]
            a.emit(b"\xc3"),
            {}
        )[2], pdata)

        fns["true_void_fn_pe"] = _add_pe_fn(a, "true_void_fn_pe", lambda: (
            a.emit(b"\x89\x11"),                  # mov [rcx], edx
            a.emit(b"\xc3"),
            {}
        )[2], pdata)

        return a.finalize(), fns["pure_arith_ret_pe"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def build_g6_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        # Unverified callee (movsd barrier -> Partial summary)
        fns["callee_mixed_sysv"] = _add_fn(a, "callee_mixed_sysv", lambda: (
            a.emit(b"\xf2\x0f\x11\x07"),          # movsd [rdi], xmm0
            a.emit(b"\x89\x37"),                  # mov [rdi], esi
            a.emit(b"\xc3"),
            {}
        )[3], fdes, syms)

        fns["callee_sparse_xmm1"] = _add_fn(a, "callee_sparse_xmm1", lambda: (
            a.emit(b"\xf2\x0f\x11\x0f"),          # movsd [rdi], xmm1
            a.emit(b"\xc3"),
            {}
        )[2], fdes, syms)

        def _mixed() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.emit(b"\xbf\x0b\x00\x00\x00")       # mov edi, 11
            a.emit(b"\xbe\x16\x00\x00\x00")       # mov esi, 22
            a.emit(b"\xf2\x0f\x58\xc0")           # addsd xmm0, xmm0
            a.emit(b"\xf2\x0f\x58\xc9")           # addsd xmm1, xmm1
            site = a.call("callee_mixed_sysv")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"call_site": site, "target_va": fns["callee_mixed_sysv"]["va"]}

        def _sparse() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.emit(b"\xbf\x05\x00\x00\x00")       # mov edi, 5
            a.emit(b"\xf2\x0f\x58\xc9")           # addsd xmm1, xmm1 (xmm0 untouched!)
            site = a.call("callee_sparse_xmm1")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"call_site": site, "target_va": fns["callee_sparse_xmm1"]["va"]}

        fns["caller_sysv_mixed"] = _add_fn(a, "caller_sysv_mixed", _mixed, fdes, syms)
        fns["caller_sysv_sparse_xmm1"] = _add_fn(a, "caller_sysv_sparse_xmm1", _sparse, fdes, syms)
        return a.finalize(), fns["caller_sysv_mixed"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g6_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        # Unverified callee (movsd barrier -> Partial summary)
        fns["callee_win64_target"] = _add_pe_fn(a, "callee_win64_target", lambda: (
            a.emit(b"\xf2\x0f\x11\x01"),          # movsd [rcx], xmm0
            a.emit(b"\xc3"),
            {}
        )[2], pdata)

        # (a) Unambiguous mixed (rcx, xmm1): slot 0 = int, slot 1 = fp
        def _unambig() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\xb9\x0b\x00\x00\x00")       # mov ecx, 11
            a.emit(b"\xf2\x0f\x58\xc9")           # addsd xmm1, xmm1
            site = a.call("callee_win64_target")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"call_site": site, "target_va": fns["callee_win64_target"]["va"]}

        # (b) Live-in rcx + defined xmm0: must NOT silently overwrite live-in rcx
        def _livein() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\xf2\x0f\x58\xc0")           # addsd xmm0, xmm0 (rcx stays live-in!)
            site = a.call("callee_win64_target")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"call_site": site, "target_va": fns["callee_win64_target"]["va"]}

        # (c) Ambiguous Win64 slot 0: BOTH ecx and xmm0 defined before call
        def _ambig() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\xb9\x2a\x00\x00\x00")       # mov ecx, 42
            a.emit(b"\xf2\x0f\x58\xc0")           # addsd xmm0, xmm0
            site = a.call("callee_win64_target")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"call_site": site, "target_va": fns["callee_win64_target"]["va"]}

        fns["caller_win64_unambiguous_rcx_xmm1"] = _add_pe_fn(a, "caller_win64_unambiguous_rcx_xmm1", _unambig, pdata)
        fns["caller_win64_livein_rcx_xmm0"] = _add_pe_fn(a, "caller_win64_livein_rcx_xmm0", _livein, pdata)
        fns["caller_win64_ambig_slot0"] = _add_pe_fn(a, "caller_win64_ambig_slot0", _ambig, pdata)
        return a.finalize(), fns["caller_win64_unambiguous_rcx_xmm1"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.14 synthetic fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true")
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    specs = [
        ("g1_movsd_shared.elf", build_g1_elf),
        ("g1_movsd_shared.pe", build_g1_pe),
        ("g2_movsd_negatives.elf", build_g2_elf),
        ("g2_movsd_negatives.pe", build_g2_pe),
        ("g3_fp_chain.elf", build_g3_elf),
        ("g4_tail_call.elf", build_g4_elf),
        ("g4_tail_call.pe", build_g4_pe),
        ("g5_void_vs_value.elf", build_g5_elf),
        ("g5_void_vs_value.pe", build_g5_pe),
        ("g6_mixed_abi.elf", build_g6_elf),
        ("g6_mixed_abi.pe", build_g6_pe),
    ]

    fixtures_meta: dict[str, Any] = {}
    for fname, builder_fn in specs:
        blob, info = builder_fn()
        fpath = out_dir / fname
        fpath.write_bytes(blob)
        fixtures_meta[fname] = {
            "file": fname,
            "sha256": sha256_bytes(blob),
            "size_bytes": len(blob),
            "functions": info["meta"],
            **({k: v for k, v in info.items() if k != "meta"}),
        }
        print(f"Wrote {fpath} ({len(blob)} bytes, sha256={fixtures_meta[fname]['sha256'][:12]}...)")

    if args.write_reference:
        ref = {
            "milestone": "R4.18.14",
            "title": "Instruction effects (movsd shared LLIL pilot), calls and C99",
            "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
            "expected_schema_version": EXPECTED_SCHEMA_VERSION,
            "ieee754_vectors": [
                {"id": "pos_zero", "bits_hex": "0x0000000000000000"},
                {"id": "neg_zero", "bits_hex": "0x8000000000000000"},
                {"id": "pos_inf", "bits_hex": "0x7ff0000000000000"},
                {"id": "neg_inf", "bits_hex": "0xfff0000000000000"},
                {"id": "qnan", "bits_hex": "0x7ff8000000000001"},
                {"id": "snan", "bits_hex": "0x7ff0000000000001"},
                {"id": "subnormal", "bits_hex": "0x0000000000000001"},
                {"id": "neg_1_5", "bits_hex": "0xbff8000000000000"},
            ],
            "lua_real_world": {
                "path": "target/r410/lua",
                "lua_pushnumber": {"va": 0x404210, "va_hex": "0x404210", "movsd_va": 0x404220},
                "lua_warning": {"va": 0x405ba0, "va_hex": "0x405ba0"},
                "math_exp": {"va": 0x418a90, "va_hex": "0x418a90", "exp_site": 0x418aa7},
            },
            "fixtures": fixtures_meta,
        }
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
