#!/usr/bin/env python3
"""Deterministic generator for R4.18.15 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, non-executed ELF64 (SysV) and PE32+ (Win64) binaries into
`--out-dir` (default: `target/r41815-fixtures/`), and writes frozen ground-truth
metadata to `evaluation/r41815/reference.json` when `--write-reference` is set.

Fixture pairs generated (10 binaries total):
  1. g1_disjoint_escape.{elf,pe}   — uncompress-style escape, disjoint spill+outparam, rbp-frame, StoreImm64 -5
  2. g2_overlap_mixed.{elf,pe}     — partial overlap 8B->4B+4B, adjacent 8B+1B escaped struct + lower spill
  3. g3_joins_and_loops.{elf,pe}   — diamond clean/dirty MemoryPhi, loop disjoint+escaped, loop clean counter
  4. g4_negatives.{elf,pe}         — indexed stack write, SP copy escape, dynamic unbalanced SP
  5. g5_indirect_and_pure.{elf,pe} — indirect store (no escape vs after escape), pure verified leaf callee
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41815-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_ANALYSIS_VERSION = 23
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
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_IAT = 12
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

    def call_iat(self, slot_va: int) -> int:
        return self._rel32(b"\xff\x15", slot_va)

    def jmp(self, target: str | int) -> int:
        return self._rel32(b"\xe9", target)

    def jz(self, target: str | int) -> int:
        return self._rel32(b"\x0f\x84", target)

    def jnz(self, target: str | int) -> int:
        return self._rel32(b"\x0f\x85", target)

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
    rodata_payload: bytes = b"revium-r41815-rodata\x00",
    data_payload: bytes = b"",
    code_builder: Any,
    needed: tuple[str, ...] = ("libc.so.6",),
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


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]] | None = None,
    code_builder: Any,
) -> tuple[bytes, dict[str, Any]]:
    imports = imports or []
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x1000
    data_rva = rdata_rva + 0x1000
    rdata_va = PE_IMAGE_BASE + rdata_rva

    iat_slots: dict[str, int] = {}
    iat_layout: list[tuple[str, list[str], int]] = []
    cur_iat_off = 0
    for dll_name, funcs in imports:
        iat_rva = data_rva + cur_iat_off
        iat_layout.append((dll_name, funcs, iat_rva))
        for i, fname in enumerate(funcs):
            slot_va = PE_IMAGE_BASE + iat_rva + i * 8
            iat_slots[f"{dll_name}!{fname}"] = slot_va
            if fname not in iat_slots:
                iat_slots[fname] = slot_va
        cur_iat_off += 8 * (len(funcs) + 1)

    code, entry_va, pdata_vas, meta = code_builder(text_va, iat_slots, rdata_va)
    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 1 page"

    rdata = bytearray(b"revium-r41815-pe\x00\x00\x00\x00")
    directories: dict[int, tuple[int, int]] = {}

    if pdata_vas:
        sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
        unwind_rva = rdata_rva + len(rdata)
        rdata.extend(b"\x01\x00\x00\x00")
        pdata_off = align_up(len(rdata), 4)
        rdata.extend(b"\x00" * (pdata_off - len(rdata)))
        pdata_rva = rdata_rva + pdata_off
        for begin_va, end_va in sorted_pdata:
            rdata.extend(struct.pack("<III", begin_va - PE_IMAGE_BASE, end_va - PE_IMAGE_BASE, unwind_rva))
        directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (pdata_rva, len(sorted_pdata) * 12)

    data_sec = bytearray(cur_iat_off)
    if imports:
        pad = align_up(len(rdata), 4) - len(rdata)
        rdata.extend(b"\x00" * pad)
        imp_desc_off = len(rdata)
        imp_desc_rva = rdata_rva + imp_desc_off
        rdata.extend(b"\x00" * (20 * (len(iat_layout) + 1)))

        def add_bytes(payload: bytes, align: int = 2) -> int:
            p = align_up(len(rdata), align) - len(rdata)
            rdata.extend(b"\x00" * p)
            off = len(rdata)
            rdata.extend(payload)
            return rdata_rva + off

        for idx, (dll_name, funcs, iat_rva) in enumerate(iat_layout):
            hn_rvas = [add_bytes(b"\x00\x00" + fn.encode("ascii") + b"\x00", 2) for fn in funcs]
            dll_rva = add_bytes(dll_name.encode("ascii") + b"\x00", 1)
            ilt_vals = hn_rvas + [0]
            ilt_rva = add_bytes(b"".join(struct.pack("<Q", v) for v in ilt_vals), 8)
            struct.pack_into("<IIIII", rdata, imp_desc_off + idx * 20, ilt_rva, 0, 0, dll_rva, iat_rva)
            iat_off_in_data = iat_rva - data_rva
            for j, val in enumerate(ilt_vals):
                struct.pack_into("<Q", data_sec, iat_off_in_data + j * 8, val)

        directories[IMAGE_DIRECTORY_ENTRY_IMPORT] = (imp_desc_rva, 20 * (len(iat_layout) + 1))
        directories[IMAGE_DIRECTORY_ENTRY_IAT] = (data_rva, cur_iat_off)

    secs: list[tuple[bytes, int, int, int, int, int, bytes]] = [
        (b".text\x00\x00\x00", text_vsize, PE_TEXT_RVA, text_raw, PE_TEXT_FILE,
         IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, code),
    ]
    cur_file = PE_TEXT_FILE + text_raw
    max_end_rva = align_up(PE_TEXT_RVA + text_vsize, 0x1000)

    if rdata:
        rv = len(rdata)
        rr = align_up(rv, 0x200)
        secs.append((b".rdata\x00\x00", rv, rdata_rva, rr, cur_file,
                     IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, bytes(rdata)))
        cur_file += rr
        max_end_rva = max(max_end_rva, align_up(rdata_rva + rv, 0x1000))

    if data_sec:
        dv = len(data_sec)
        dr = align_up(dv, 0x200)
        secs.append((b".data\x00\x00\x00", dv, data_rva, dr, cur_file,
                     IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, bytes(data_sec)))
        cur_file += dr
        max_end_rva = max(max_end_rva, align_up(data_rva + dv, 0x1000))

    buf = bytearray(cur_file)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, len(secs))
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
    put32(buf, 0xD0, max_end_rva)
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)

    for idx, (drva, dsz) in directories.items():
        put32(buf, 0x108 + idx * 8, drva)
        put32(buf, 0x10C + idx * 8, dsz)

    for i, (name8, vsize, rva, raw_sz, foff, chars, payload) in enumerate(secs):
        at = 0x188 + i * 40
        buf[at : at + 8] = name8
        struct.pack_into("<IIII", buf, at + 8, vsize, rva, raw_sz, foff)
        put32(buf, at + 36, chars)
        buf[foff : foff + len(payload)] = payload

    return bytes(buf), {"meta": meta, "iat_slots": {k: hex(v) for k, v in iat_slots.items()}, "rdata_va": rdata_va}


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
# Group 1: Disjoint escape, rbp frame, StoreImm64 -5 (ELF64 & PE32+)
# ---------------------------------------------------------------------------

def build_g1_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = plt["ext_fill"]

        def _uncompress() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")            # endbr64
            a.emit(b"\x48\x83\xec\x18")            # sub rsp, 0x18 (rsp=-24)
            s_st = a.emit(b"\x48\x89\x4c\x24\x08") # mov [rsp+0x08], rcx -> [-16, -8)
            s_lea = a.emit(b"\x48\x8d\x4c\x24\x08") # lea rcx, [rsp+0x08]
            s_call = a.call(ext_fill)
            a.emit(b"\x48\x83\xc4\x18")            # add rsp, 0x18
            a.emit(b"\xc3")                        # ret
            return {
                "abi": "sysv_amd64",
                "obj_escaped_start": -16,
                "store_site": s_st,
                "escape_site": s_lea,
                "call_site": s_call,
            }

        def _disjoint_spill() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")                          # endbr64
            a.emit(b"\x48\x83\xec\x18")                          # sub rsp, 0x18 (rsp=-24)
            s_low_w = a.emit(b"\x48\x89\x7c\x24\x08")            # mov [rsp+0x08], rdi -> [-16, -8)
            s_hi_w = a.emit(b"\x48\xc7\x44\x24\x10\x07\x00\x00\x00")  # mov qword [rsp+0x10], 7 -> [-8, 0)
            s_lea = a.emit(b"\x48\x8d\x7c\x24\x10")              # lea rdi, [rsp+0x10]
            s_call = a.call(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x08")            # mov rax, [rsp+0x08]
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x10")             # mov rcx, [rsp+0x10]
            a.emit(b"\x48\x01\xc8")                              # add rax, rcx
            a.emit(b"\x48\x83\xc4\x18")                          # add rsp, 0x18
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "sysv_amd64",
                "obj_low_start": -16,
                "obj_high_start": -8,
                "low_write_site": s_low_w,
                "high_write_site": s_hi_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _disjoint_rbp() -> dict[str, Any]:
            a.emit(b"\x55")                                      # push rbp (rsp=-8)
            a.emit(b"\x48\x89\xe5")                              # mov rbp, rsp (rbp=-8)
            a.emit(b"\x48\x83\xec\x10")                          # sub rsp, 0x10 (rsp=-24)
            s_low_w = a.emit(b"\x48\x89\x7d\xf0")                # mov [rbp-0x10], rdi -> [-24, -16)
            s_hi_w = a.emit(b"\x48\xc7\x45\xf8\x09\x00\x00\x00") # mov qword [rbp-0x08], 9 -> [-16, -8)
            s_lea = a.emit(b"\x48\x8d\x7d\xf8")                  # lea rdi, [rbp-0x08]
            s_call = a.call(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x45\xf0")                # mov rax, [rbp-0x10]
            s_hi_r = a.emit(b"\x48\x8b\x4d\xf8")                 # mov rcx, [rbp-0x08]
            a.emit(b"\x48\x01\xc8")                              # add rax, rcx
            a.emit(b"\x48\x83\xc4\x10")                          # add rsp, 0x10
            a.emit(b"\x5d")                                      # pop rbp
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "sysv_amd64",
                "obj_low_start": -24,
                "obj_high_start": -16,
                "low_write_site": s_low_w,
                "high_write_site": s_hi_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _store_imm64_neg() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")                          # endbr64
            a.emit(b"\x48\x83\xec\x18")                          # sub rsp, 0x18 (rsp=-24)
            s_st = a.emit(b"\x48\xc7\x44\x24\x08\xfb\xff\xff\xff")  # mov qword [rsp+0x08], -5 -> [-16, -8)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")               # mov rax, [rsp+0x08]
            a.emit(b"\x48\x01\xf8")                              # add rax, rdi
            a.emit(b"\x48\x83\xc4\x18")                          # add rsp, 0x18
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "sysv_amd64",
                "obj_start": -16,
                "imm_signed": -5,
                "imm_u64_hex": "0xfffffffffffffffb",
                "store_site": s_st,
                "read_site": s_rd,
            }

        fns["fn_uncompress_style"] = _add_fn(a, "fn_uncompress_style", _uncompress, fdes, syms)
        fns["fn_disjoint_spill_and_outparam"] = _add_fn(a, "fn_disjoint_spill_and_outparam", _disjoint_spill, fdes, syms)
        fns["fn_disjoint_spill_rbp"] = _add_fn(a, "fn_disjoint_spill_rbp", _disjoint_rbp, fdes, syms)
        fns["fn_store_imm64_neg"] = _add_fn(a, "fn_store_imm64_neg", _store_imm64_neg, fdes, syms)
        return a.finalize(), fns["fn_uncompress_style"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_fill"], code_builder=builder)


def build_g1_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, iat: dict[str, int], _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = iat["ext_fill"]

        def _uncompress() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")            # sub rsp, 0x38 (rsp=-56, 32B shadow)
            s_st = a.emit(b"\x4c\x89\x4c\x24\x28") # mov [rsp+0x28], r9 -> [-16, -8)
            s_lea = a.emit(b"\x4c\x8d\x4c\x24\x28") # lea r9, [rsp+0x28]
            s_call = a.call_iat(ext_fill)
            a.emit(b"\x48\x83\xc4\x38")            # add rsp, 0x38
            a.emit(b"\xc3")                        # ret
            return {
                "abi": "win64",
                "obj_escaped_start": -16,
                "store_site": s_st,
                "escape_site": s_lea,
                "call_site": s_call,
            }

        def _disjoint_spill() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")                          # sub rsp, 0x38 (rsp=-56)
            s_low_w = a.emit(b"\x48\x89\x4c\x24\x20")            # mov [rsp+0x20], rcx -> [-24, -16)
            s_hi_w = a.emit(b"\x48\xc7\x44\x24\x28\x07\x00\x00\x00")  # mov qword [rsp+0x28], 7 -> [-16, -8)
            s_lea = a.emit(b"\x48\x8d\x4c\x24\x28")              # lea rcx, [rsp+0x28]
            s_call = a.call_iat(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x20")            # mov rax, [rsp+0x20]
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x28")             # mov rcx, [rsp+0x28]
            a.emit(b"\x48\x01\xc8")                              # add rax, rcx
            a.emit(b"\x48\x83\xc4\x38")                          # add rsp, 0x38
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "win64",
                "obj_low_start": -24,
                "obj_high_start": -16,
                "low_write_site": s_low_w,
                "high_write_site": s_hi_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _disjoint_rbp() -> dict[str, Any]:
            a.emit(b"\x55")                                      # push rbp (rsp=-8)
            a.emit(b"\x48\x89\xe5")                              # mov rbp, rsp (rbp=-8)
            a.emit(b"\x48\x83\xec\x30")                          # sub rsp, 0x30 (rsp=-56, 32B shadow)
            s_low_w = a.emit(b"\x48\x89\x4d\xf0")                # mov [rbp-0x10], rcx -> [-24, -16)
            s_hi_w = a.emit(b"\x48\xc7\x45\xf8\x09\x00\x00\x00") # mov qword [rbp-0x08], 9 -> [-16, -8)
            s_lea = a.emit(b"\x48\x8d\x4d\xf8")                  # lea rcx, [rbp-0x08]
            s_call = a.call_iat(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x45\xf0")                # mov rax, [rbp-0x10]
            s_hi_r = a.emit(b"\x48\x8b\x4d\xf8")                 # mov rcx, [rbp-0x08]
            a.emit(b"\x48\x01\xc8")                              # add rax, rcx
            a.emit(b"\x48\x83\xc4\x30")                          # add rsp, 0x30
            a.emit(b"\x5d")                                      # pop rbp
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "win64",
                "obj_low_start": -24,
                "obj_high_start": -16,
                "low_write_site": s_low_w,
                "high_write_site": s_hi_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _store_imm64_neg() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")                          # sub rsp, 0x38 (rsp=-56)
            s_st = a.emit(b"\x48\xc7\x44\x24\x20\xfb\xff\xff\xff")  # mov qword [rsp+0x20], -5 -> [-24, -16)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")               # mov rax, [rsp+0x20]
            a.emit(b"\x48\x01\xc8")                              # add rax, rcx
            a.emit(b"\x48\x83\xc4\x38")                          # add rsp, 0x38
            a.emit(b"\xc3")                                      # ret
            return {
                "abi": "win64",
                "obj_start": -24,
                "imm_signed": -5,
                "imm_u64_hex": "0xfffffffffffffffb",
                "store_site": s_st,
                "read_site": s_rd,
            }

        fns["fn_uncompress_style"] = _add_pe_fn(a, "fn_uncompress_style", _uncompress, pdata)
        fns["fn_disjoint_spill_and_outparam"] = _add_pe_fn(a, "fn_disjoint_spill_and_outparam", _disjoint_spill, pdata)
        fns["fn_disjoint_spill_rbp"] = _add_pe_fn(a, "fn_disjoint_spill_rbp", _disjoint_rbp, pdata)
        fns["fn_store_imm64_neg"] = _add_pe_fn(a, "fn_store_imm64_neg", _store_imm64_neg, pdata)
        return a.finalize(), fns["fn_uncompress_style"]["va"], pdata, fns

    return build_pe_image(imports=[("extlib.dll", ["ext_fill"])], code_builder=builder)


# ---------------------------------------------------------------------------
# Group 2: Partial overlap & adjacent escaped struct (ELF64 & PE32+)
# ---------------------------------------------------------------------------

def build_g2_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = plt["ext_fill"]

        def _partial_overlap() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            s_w = a.emit(b"\x48\x89\x7c\x24\x08")   # mov [rsp+0x08], rdi -> [-16, -8)
            s_r0 = a.emit(b"\x8b\x44\x24\x08")      # mov eax, [rsp+0x08] -> [-16, -12) 4B
            s_r1 = a.emit(b"\x8b\x4c\x24\x0c")      # mov ecx, [rsp+0x0c] -> [-12, -8) 4B
            a.emit(b"\x01\xc8")                     # add eax, ecx
            a.emit(b"\x48\x83\xc4\x18")             # add rsp, 0x18
            a.emit(b"\xc3")                         # ret
            return {"abi": "sysv_amd64", "obj_start": -16, "write_site": s_w, "read_lo_site": s_r0, "read_hi_site": s_r1}

        def _adjacent_struct() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")             # sub rsp, 0x28 (rsp=-40)
            s_low_w = a.emit(b"\x48\x89\x3c\x24")   # mov [rsp+0x00], rdi -> [-40, -32)
            s_val_w = a.emit(b"\x48\x89\x74\x24\x10")  # mov [rsp+0x10], rsi -> [-24, -16)
            s_tag_w = a.emit(b"\xc6\x44\x24\x18\x13")  # mov byte [rsp+0x18], 0x13 -> [-16, -15)
            s_lea = a.emit(b"\x48\x8d\x7c\x24\x10") # lea rdi, [rsp+0x10] -> escapes -24
            s_call = a.call(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x04\x24")   # mov rax, [rsp+0x00] -> survives
            s_val_r = a.emit(b"\x48\x8b\x4c\x24\x10")  # mov rcx, [rsp+0x10] -> escaped/clobbered
            a.emit(b"\x48\x01\xc8")                 # add rax, rcx
            s_tag_r = a.emit(b"\x0f\xb6\x54\x24\x18")  # movzx edx, byte [rsp+0x18] -> escaped/clobbered
            a.emit(b"\x48\x01\xd0")                 # add rax, rdx
            a.emit(b"\x48\x83\xc4\x28")             # add rsp, 0x28
            a.emit(b"\xc3")                         # ret
            return {
                "abi": "sysv_amd64",
                "obj_low_start": -40,
                "obj_val_start": -24,
                "obj_tag_start": -16,
                "low_write_site": s_low_w,
                "val_write_site": s_val_w,
                "tag_write_site": s_tag_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "val_read_site": s_val_r,
                "tag_read_site": s_tag_r,
            }

        fns["fn_partial_overlap_read"] = _add_fn(a, "fn_partial_overlap_read", _partial_overlap, fdes, syms)
        fns["fn_adjacent_escaped_struct"] = _add_fn(a, "fn_adjacent_escaped_struct", _adjacent_struct, fdes, syms)
        return a.finalize(), fns["fn_partial_overlap_read"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_fill"], code_builder=builder)


def build_g2_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, iat: dict[str, int], _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = iat["ext_fill"]

        def _partial_overlap() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            s_w = a.emit(b"\x48\x89\x4c\x24\x20")   # mov [rsp+0x20], rcx -> [-24, -16)
            s_r0 = a.emit(b"\x8b\x44\x24\x20")      # mov eax, [rsp+0x20] -> [-24, -20) 4B
            s_r1 = a.emit(b"\x8b\x4c\x24\x24")      # mov ecx, [rsp+0x24] -> [-20, -16) 4B
            a.emit(b"\x01\xc8")                     # add eax, ecx
            a.emit(b"\x48\x83\xc4\x38")             # add rsp, 0x38
            a.emit(b"\xc3")                         # ret
            return {"abi": "win64", "obj_start": -24, "write_site": s_w, "read_lo_site": s_r0, "read_hi_site": s_r1}

        def _adjacent_struct() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x48")             # sub rsp, 0x48 (rsp=-72)
            s_low_w = a.emit(b"\x48\x89\x4c\x24\x20")  # mov [rsp+0x20], rcx -> [-40, -32)
            s_val_w = a.emit(b"\x48\x89\x54\x24\x30")  # mov [rsp+0x30], rdx -> [-24, -16)
            s_tag_w = a.emit(b"\xc6\x44\x24\x38\x13")  # mov byte [rsp+0x38], 0x13 -> [-16, -15)
            s_lea = a.emit(b"\x48\x8d\x4c\x24\x30") # lea rcx, [rsp+0x30] -> escapes -24
            s_call = a.call_iat(ext_fill)
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20] -> survives
            s_val_r = a.emit(b"\x48\x8b\x4c\x24\x30")  # mov rcx, [rsp+0x30] -> escaped/clobbered
            a.emit(b"\x48\x01\xc8")                 # add rax, rcx
            s_tag_r = a.emit(b"\x0f\xb6\x54\x24\x38")  # movzx edx, byte [rsp+0x38] -> escaped/clobbered
            a.emit(b"\x48\x01\xd0")                 # add rax, rdx
            a.emit(b"\x48\x83\xc4\x48")             # add rsp, 0x48
            a.emit(b"\xc3")                         # ret
            return {
                "abi": "win64",
                "obj_low_start": -40,
                "obj_val_start": -24,
                "obj_tag_start": -16,
                "low_write_site": s_low_w,
                "val_write_site": s_val_w,
                "tag_write_site": s_tag_w,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "val_read_site": s_val_r,
                "tag_read_site": s_tag_r,
            }

        fns["fn_partial_overlap_read"] = _add_pe_fn(a, "fn_partial_overlap_read", _partial_overlap, pdata)
        fns["fn_adjacent_escaped_struct"] = _add_pe_fn(a, "fn_adjacent_escaped_struct", _adjacent_struct, pdata)
        return a.finalize(), fns["fn_partial_overlap_read"]["va"], pdata, fns

    return build_pe_image(imports=[("extlib.dll", ["ext_fill"])], code_builder=builder)


# ---------------------------------------------------------------------------
# Group 3: Diamond & loop Memory SSA (ELF64 & PE32+)
# ---------------------------------------------------------------------------

def build_g3_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = plt["ext_fill"]

        def _diamond_clean() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x85\xff")                     # test edi, edi
            a.jz("dc_else")
            a.emit(b"\x48\xc7\x44\x24\x08\x0a\x00\x00\x00")  # mov qword [rsp+0x08], 10
            a.jmp("dc_join")
            a.label("dc_else")
            a.emit(b"\x48\xc7\x44\x24\x08\x14\x00\x00\x00")  # mov qword [rsp+0x08], 20
            join_va = a.label("dc_join")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x18")             # add rsp, 0x18
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "obj_start": -16, "join_va": join_va, "read_site": s_rd}

        def _diamond_dirty() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\xc7\x44\x24\x08\x01\x00\x00\x00")  # mov qword [rsp+0x08], 1
            s_lea = a.emit(b"\x48\x8d\x7c\x24\x08") # lea rdi, [rsp+0x08]
            a.emit(b"\x85\xf6")                     # test esi, esi
            a.jz("dd_else")
            s_call = a.call(ext_fill)               # arm 1: clobber!
            a.jmp("dd_join")
            a.label("dd_else")
            a.emit(b"\x48\xc7\x44\x24\x08\x02\x00\x00\x00")  # arm 2: clean constant write
            join_va = a.label("dd_join")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x18")             # add rsp, 0x18
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "obj_start": -16, "escape_site": s_lea, "call_site": s_call, "join_va": join_va, "read_site": s_rd}

        def _loop_disjoint() -> dict[str, Any]:
            a.emit(b"\x53")                         # push rbx (rsp=-8)
            a.emit(b"\x48\x83\xec\x20")             # sub rsp, 0x20 (rsp=-40)
            a.emit(b"\x89\xf3")                     # mov ebx, esi
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> obj_low [-32, -24)
            a.emit(b"\x48\xc7\x44\x24\x10\x05\x00\x00\x00")  # mov qword [rsp+0x10], 5 -> obj_high [-24, -16)
            hdr = a.label("ld_loop")
            s_lea = a.emit(b"\x48\x8d\x7c\x24\x10") # lea rdi, [rsp+0x10]
            s_call = a.call(ext_fill)
            a.emit(b"\x83\xeb\x01")                 # sub ebx, 1
            a.jnz("ld_loop")
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08] -> survives
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x10")   # mov rcx, [rsp+0x10] -> clobbered
            a.emit(b"\x48\x01\xc8")                 # add rax, rcx
            a.emit(b"\x48\x83\xc4\x20")             # add rsp, 0x20
            a.emit(b"\x5b")                         # pop rbx
            a.emit(b"\xc3")
            return {
                "abi": "sysv_amd64",
                "obj_low_start": -32,
                "obj_high_start": -24,
                "loop_header_va": hdr,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _loop_clean() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\xc7\x44\x24\x08\x00\x00\x00\x00")  # mov qword [rsp+0x08], 0 -> [-16, -8)
            hdr = a.label("lc_loop")
            a.emit(b"\x48\x8b\x44\x24\x08")         # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc0\x01")             # add rax, 1
            a.emit(b"\x48\x89\x44\x24\x08")         # mov [rsp+0x08], rax
            a.emit(b"\x83\xef\x01")                 # sub edi, 1
            a.jnz("lc_loop")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x18")             # add rsp, 0x18
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "obj_start": -16, "loop_header_va": hdr, "read_site": s_rd}

        fns["fn_diamond_clean_phi"] = _add_fn(a, "fn_diamond_clean_phi", _diamond_clean, fdes, syms)
        fns["fn_diamond_dirty_phi"] = _add_fn(a, "fn_diamond_dirty_phi", _diamond_dirty, fdes, syms)
        fns["fn_loop_disjoint_and_escaped"] = _add_fn(a, "fn_loop_disjoint_and_escaped", _loop_disjoint, fdes, syms)
        fns["fn_loop_clean_counter"] = _add_fn(a, "fn_loop_clean_counter", _loop_clean, fdes, syms)
        return a.finalize(), fns["fn_diamond_clean_phi"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_fill"], code_builder=builder)


def build_g3_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, iat: dict[str, int], _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = iat["ext_fill"]

        def _diamond_clean() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x85\xc9")                     # test ecx, ecx
            a.jz("dc_else")
            a.emit(b"\x48\xc7\x44\x24\x20\x0a\x00\x00\x00")  # mov qword [rsp+0x20], 10 -> [-24, -16)
            a.jmp("dc_join")
            a.label("dc_else")
            a.emit(b"\x48\xc7\x44\x24\x20\x14\x00\x00\x00")  # mov qword [rsp+0x20], 20
            join_va = a.label("dc_join")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "obj_start": -24, "join_va": join_va, "read_site": s_rd}

        def _diamond_dirty() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\xc7\x44\x24\x20\x01\x00\x00\x00")  # mov qword [rsp+0x20], 1 -> [-24, -16)
            s_lea = a.emit(b"\x48\x8d\x4c\x24\x20") # lea rcx, [rsp+0x20]
            a.emit(b"\x85\xd2")                     # test edx, edx
            a.jz("dd_else")
            s_call = a.call_iat(ext_fill)
            a.jmp("dd_join")
            a.label("dd_else")
            a.emit(b"\x48\xc7\x44\x24\x20\x02\x00\x00\x00")  # mov qword [rsp+0x20], 2
            join_va = a.label("dd_join")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "obj_start": -24, "escape_site": s_lea, "call_site": s_call, "join_va": join_va, "read_site": s_rd}

        def _loop_disjoint() -> dict[str, Any]:
            a.emit(b"\x53")                         # push rbx (rsp=-8)
            a.emit(b"\x48\x83\xec\x40")             # sub rsp, 0x40 (rsp=-72)
            a.emit(b"\x89\xd3")                     # mov ebx, edx
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> obj_low [-40, -32)
            a.emit(b"\x48\xc7\x44\x24\x28\x05\x00\x00\x00")  # mov qword [rsp+0x28], 5 -> obj_high [-32, -24)
            hdr = a.label("ld_loop")
            s_lea = a.emit(b"\x48\x8d\x4c\x24\x28") # lea rcx, [rsp+0x28]
            s_call = a.call_iat(ext_fill)
            a.emit(b"\x83\xeb\x01")                 # sub ebx, 1
            a.jnz("ld_loop")
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20] -> survives
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x28")   # mov rcx, [rsp+0x28] -> clobbered
            a.emit(b"\x48\x01\xc8")
            a.emit(b"\x48\x83\xc4\x40")
            a.emit(b"\x5b")
            a.emit(b"\xc3")
            return {
                "abi": "win64",
                "obj_low_start": -40,
                "obj_high_start": -32,
                "loop_header_va": hdr,
                "escape_site": s_lea,
                "call_site": s_call,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _loop_clean() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")  # mov qword [rsp+0x20], 0 -> [-24, -16)
            hdr = a.label("lc_loop")
            a.emit(b"\x48\x8b\x44\x24\x20")         # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc0\x01")             # add rax, 1
            a.emit(b"\x48\x89\x44\x24\x20")         # mov [rsp+0x20], rax
            a.emit(b"\x83\xe9\x01")                 # sub ecx, 1
            a.jnz("lc_loop")
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "obj_start": -24, "loop_header_va": hdr, "read_site": s_rd}

        fns["fn_diamond_clean_phi"] = _add_pe_fn(a, "fn_diamond_clean_phi", _diamond_clean, pdata)
        fns["fn_diamond_dirty_phi"] = _add_pe_fn(a, "fn_diamond_dirty_phi", _diamond_dirty, pdata)
        fns["fn_loop_disjoint_and_escaped"] = _add_pe_fn(a, "fn_loop_disjoint_and_escaped", _loop_disjoint, pdata)
        fns["fn_loop_clean_counter"] = _add_pe_fn(a, "fn_loop_clean_counter", _loop_clean, pdata)
        return a.finalize(), fns["fn_diamond_clean_phi"]["va"], pdata, fns

    return build_pe_image(imports=[("extlib.dll", ["ext_fill"])], code_builder=builder)


# ---------------------------------------------------------------------------
# Group 4: Negative controls — full invalidation (ELF64 & PE32+)
# ---------------------------------------------------------------------------

def build_g4_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = plt["ext_fill"]

        def _indexed_write() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")             # sub rsp, 0x28 (rsp=-40)
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> [-32, -24)
            a.emit(b"\x48\x89\x74\x24\x10")         # mov [rsp+0x10], rsi -> [-24, -16)
            s_idx = a.emit(b"\x89\x54\x8c\x08")     # mov [rsp+rcx*4+0x08], edx
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "barrier_site": s_idx, "read_site": s_rd}

        def _sp_copy() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> [-16, -8)
            s_cp = a.emit(b"\x48\x89\xe6")          # mov rsi, rsp
            s_call = a.call(ext_fill)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "escape_site": s_cp, "call_site": s_call, "read_site": s_rd}

        def _dyn_sp() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi
            s_dyn = a.emit(b"\x48\x29\xc4")         # sub rsp, rax
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "barrier_site": s_dyn, "read_site": s_rd}

        fns["fn_indexed_stack_write"] = _add_fn(a, "fn_indexed_stack_write", _indexed_write, fdes, syms)
        fns["fn_sp_copy_escape"] = _add_fn(a, "fn_sp_copy_escape", _sp_copy, fdes, syms)
        fns["fn_dynamic_sp_unbalanced"] = _add_fn(a, "fn_dynamic_sp_unbalanced", _dyn_sp, fdes, syms)
        return a.finalize(), fns["fn_indexed_stack_write"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_fill"], code_builder=builder)


def build_g4_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, iat: dict[str, int], _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = iat["ext_fill"]

        def _indexed_write() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x48")             # sub rsp, 0x48 (rsp=-72)
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> [-40, -32)
            a.emit(b"\x48\x89\x54\x24\x28")         # mov [rsp+0x28], rdx -> [-32, -24)
            s_idx = a.emit(b"\x42\x89\x54\x84\x20") # mov [rsp+r8*4+0x20], edx
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x48")
            a.emit(b"\xc3")
            return {"abi": "win64", "barrier_site": s_idx, "read_site": s_rd}

        def _sp_copy() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> [-24, -16)
            s_cp = a.emit(b"\x48\x89\xe2")          # mov rdx, rsp
            s_call = a.call_iat(ext_fill)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "escape_site": s_cp, "call_site": s_call, "read_site": s_rd}

        def _dyn_sp() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx
            s_dyn = a.emit(b"\x48\x29\xc4")         # sub rsp, rax
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\xc3")
            return {"abi": "win64", "barrier_site": s_dyn, "read_site": s_rd}

        fns["fn_indexed_stack_write"] = _add_pe_fn(a, "fn_indexed_stack_write", _indexed_write, pdata)
        fns["fn_sp_copy_escape"] = _add_pe_fn(a, "fn_sp_copy_escape", _sp_copy, pdata)
        fns["fn_dynamic_sp_unbalanced"] = _add_pe_fn(a, "fn_dynamic_sp_unbalanced", _dyn_sp, pdata)
        return a.finalize(), fns["fn_indexed_stack_write"]["va"], pdata, fns

    return build_pe_image(imports=[("extlib.dll", ["ext_fill"])], code_builder=builder)


# ---------------------------------------------------------------------------
# Group 5: Indirect store & pure verified leaf callee (ELF64 & PE32+)
# ---------------------------------------------------------------------------

def build_g5_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        fns["pure_add7"] = _add_fn(a, "pure_add7", lambda: (
            a.emit(b"\x89\xf8"),                    # mov eax, edi
            a.emit(b"\x83\xc0\x07"),                # add eax, 7
            a.emit(b"\xc3"),                        # ret
            {"abi": "sysv_amd64"}
        )[3], fdes, syms)

        def _ind_no_esc() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> [-16, -8)
            s_ind = a.emit(b"\x89\x37")             # mov [rdi], esi (no stack escape)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08]
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "obj_start": -16, "indirect_site": s_ind, "read_site": s_rd}

        def _ind_after_esc() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> obj_low [-16, -8)
            a.emit(b"\x48\xc7\x44\x24\x10\x03\x00\x00\x00")  # mov qword [rsp+0x10], 3 -> obj_high [-8, 0)
            s_lea = a.emit(b"\x48\x8d\x44\x24\x10") # lea rax, [rsp+0x10]
            s_ind = a.emit(b"\x89\x30")             # mov [rax], esi
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x08")  # mov rax, [rsp+0x08] -> survives
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x10")   # mov rcx, [rsp+0x10] -> clobbered
            a.emit(b"\x48\x01\xc8")                 # add rax, rcx
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {
                "abi": "sysv_amd64",
                "obj_low_start": -16,
                "obj_high_start": -8,
                "escape_site": s_lea,
                "indirect_site": s_ind,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _pure_callee() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x18")             # sub rsp, 0x18 (rsp=-24)
            a.emit(b"\x48\x89\x7c\x24\x08")         # mov [rsp+0x08], rdi -> [-16, -8)
            s_call = a.call("pure_add7")
            s_rd = a.emit(b"\x48\x8b\x4c\x24\x08")  # mov rcx, [rsp+0x08] -> survives
            a.emit(b"\x48\x01\xc8")                 # add rax, rcx
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {"abi": "sysv_amd64", "obj_start": -16, "call_site": s_call, "callee_va": fns["pure_add7"]["va"], "read_site": s_rd}

        fns["fn_indirect_store_no_escape"] = _add_fn(a, "fn_indirect_store_no_escape", _ind_no_esc, fdes, syms)
        fns["fn_indirect_store_after_escape"] = _add_fn(a, "fn_indirect_store_after_escape", _ind_after_esc, fdes, syms)
        fns["fn_pure_verified_callee"] = _add_fn(a, "fn_pure_verified_callee", _pure_callee, fdes, syms)
        return a.finalize(), fns["fn_indirect_store_no_escape"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_g5_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, _iat: dict[str, int], _rdata_va: int) -> Any:
        a = Asm(text_va)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        fns["pure_add7"] = _add_pe_fn(a, "pure_add7", lambda: (
            a.emit(b"\x89\xc8"),                    # mov eax, ecx
            a.emit(b"\x83\xc0\x07"),                # add eax, 7
            a.emit(b"\xc3"),                        # ret
            {"abi": "win64"}
        )[3], pdata)

        def _ind_no_esc() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> [-24, -16)
            s_ind = a.emit(b"\x89\x11")             # mov [rcx], edx (no stack escape)
            s_rd = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20]
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "obj_start": -24, "indirect_site": s_ind, "read_site": s_rd}

        def _ind_after_esc() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> obj_low [-24, -16)
            a.emit(b"\x48\xc7\x44\x24\x28\x03\x00\x00\x00")  # mov qword [rsp+0x28], 3 -> obj_high [-16, -8)
            s_lea = a.emit(b"\x48\x8d\x44\x24\x28") # lea rax, [rsp+0x28]
            s_ind = a.emit(b"\x89\x10")             # mov [rax], edx
            s_low_r = a.emit(b"\x48\x8b\x44\x24\x20")  # mov rax, [rsp+0x20] -> survives
            s_hi_r = a.emit(b"\x48\x8b\x4c\x24\x28")   # mov rcx, [rsp+0x28] -> clobbered
            a.emit(b"\x48\x01\xc8")
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {
                "abi": "win64",
                "obj_low_start": -24,
                "obj_high_start": -16,
                "escape_site": s_lea,
                "indirect_site": s_ind,
                "low_read_site": s_low_r,
                "high_read_site": s_hi_r,
            }

        def _pure_callee() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")             # sub rsp, 0x38 (rsp=-56)
            a.emit(b"\x48\x89\x4c\x24\x20")         # mov [rsp+0x20], rcx -> [-24, -16)
            s_call = a.call("pure_add7")
            s_rd = a.emit(b"\x48\x8b\x4c\x24\x20")  # mov rcx, [rsp+0x20] -> survives
            a.emit(b"\x48\x01\xc8")
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"abi": "win64", "obj_start": -24, "call_site": s_call, "callee_va": fns["pure_add7"]["va"], "read_site": s_rd}

        fns["fn_indirect_store_no_escape"] = _add_pe_fn(a, "fn_indirect_store_no_escape", _ind_no_esc, pdata)
        fns["fn_indirect_store_after_escape"] = _add_pe_fn(a, "fn_indirect_store_after_escape", _ind_after_esc, pdata)
        fns["fn_pure_verified_callee"] = _add_pe_fn(a, "fn_pure_verified_callee", _pure_callee, pdata)
        return a.finalize(), fns["fn_indirect_store_no_escape"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.15 synthetic fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true")
    args = parser.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    specs = [
        ("g1_disjoint_escape.elf", build_g1_elf),
        ("g1_disjoint_escape.pe", build_g1_pe),
        ("g2_overlap_mixed.elf", build_g2_elf),
        ("g2_overlap_mixed.pe", build_g2_pe),
        ("g3_joins_and_loops.elf", build_g3_elf),
        ("g3_joins_and_loops.pe", build_g3_pe),
        ("g4_negatives.elf", build_g4_elf),
        ("g4_negatives.pe", build_g4_pe),
        ("g5_indirect_and_pure.elf", build_g5_elf),
        ("g5_indirect_and_pure.pe", build_g5_pe),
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
            "milestone": "R4.18.15",
            "title": "Stack objects (Memory SSA pilot) & repeat agent pilot",
            "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
            "expected_schema_version": EXPECTED_SCHEMA_VERSION,
            "real_world": {
                "minigzip_path": "target/r410/minigzip",
                "minigzip_uncompress": {"va": 0x40fec0, "va_hex": "0x40fec0"},
                "lua_path": "target/r410/lua",
                "lua_str_len": {
                    "va": 0x421dc0,
                    "va_hex": "0x421dc0",
                    "surviving_offset": -0x20,
                    "invalidated_offset": -0x18,
                },
                "lua_luaK_int": {
                    "va": 0x40a8b0,
                    "va_hex": "0x40a8b0",
                    "surviving_offsets": [-0x38, -0x2c],
                    "escaped_offsets": [-0x28, -0x20],
                },
                "lua_luaH_getstr": {
                    "va": 0x426450,
                    "va_hex": "0x426450",
                },
                "lua_luaL_checknumber": {
                    "va": 0x407070,
                    "va_hex": "0x407070",
                    "surviving_offset": -0x30,
                    "escaped_offset": -0x24,
                },
            },
            "fixtures": fixtures_meta,
        }
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
