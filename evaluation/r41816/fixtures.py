#!/usr/bin/env python3
"""Deterministic generator for R4.18.16 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, non-executed ELF64 (SysV) and PE32+ (Win64) binaries into
`--out` (default: `target/r41816-fixtures/`), and writes withheld ground-truth
metadata to `--reference` (default: `evaluation/r41816/reference.json`).

Fixtures generated (14 binaries total):
  1. p1_batch_parity.{elf,pe}              — multi-fn call graph, shared callee, escaped stack frame, diag stop
  2. p2_cache_invalidation.{elf,pe}        — base image for cache invalidation
  3. p2_cache_invalidation_mutated.{elf,pe}— 1-byte mutated twin (+7 -> +9 in leaf_add_k)
  4. p3_cancel_budget.{elf,pe}             — branchy multi-block/multi-callee chain for budget/cancel controls
  5. p4_k3_like_partial.{elf,pe}           — lower-VA unrelated callees + root hitting explicit cpuid stop
  6. p5_pe_imports_and_c3.pe               — PE32+ with TESTDLL.dll!ext_target, AUXDLL.dll!aux_helper, call r8
  7. p5_elf_unresolved.elf                 — ELF64 negative control (PLT + indirect call r8, no PE DLL name)
  8. p6_intervals_and_xrefs.{elf,pe}       — exact entry, interior, cold shared multi-owner frag, padded exclusive end, in/out xrefs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41816-fixtures")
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
    """Minimal x86-64 assembler with rel32 fixups and file-offset tracking."""

    def __init__(self, base_va: int, text_file_off: int) -> None:
        self.base_va = base_va
        self.text_file_off = text_file_off
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str | int, int]] = []

    def va(self) -> int:
        return self.base_va + len(self.buf)

    def file_off(self) -> int:
        return self.text_file_off + len(self.buf)

    def align(self, boundary: int = 16) -> None:
        pad = align_up(len(self.buf), boundary) - len(self.buf)
        if pad:
            self.buf.extend(b"\x90" * pad)

    def gap(self, nbytes: int = 16, byte: bytes = b"\xcc") -> None:
        self.buf.extend(byte * nbytes)

    def label(self, name: str) -> int:
        self.labels[name] = self.va()
        return self.labels[name]

    def emit(self, data: bytes) -> dict[str, Any]:
        va = self.va()
        foff = self.file_off()
        self.buf.extend(data)
        return {
            "va": va,
            "va_hex": hex(va),
            "file_offset": foff,
            "length": len(data),
            "bytes_hex": data.hex(),
        }

    def _rel32(self, op: bytes, target: str | int) -> dict[str, Any]:
        va = self.va()
        foff = self.file_off()
        self.buf.extend(op)
        patch = len(self.buf)
        self.buf.extend(b"\x00\x00\x00\x00")
        self.fixups.append((patch, target, self.va()))
        return {
            "va": va,
            "va_hex": hex(va),
            "file_offset": foff,
            "length": len(op) + 4,
            "patch_off": patch,
        }

    def call(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe8", target)

    def call_iat(self, slot_va: int) -> dict[str, Any]:
        return self._rel32(b"\xff\x15", slot_va)

    def jmp(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe9", target)

    def jz(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\x0f\x84", target)

    def jnz(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\x0f\x85", target)

    def finalize(self) -> bytes:
        for patch, target, next_va in self.fixups:
            tva = self.labels[target] if isinstance(target, str) else target
            disp = tva - next_va
            if not (-(1 << 31) <= disp < (1 << 31)):
                raise ValueError(f"rel32 overflow for {target}: {disp}")
            struct.pack_into("<i", self.buf, patch, disp)
        return bytes(self.buf)

    def refresh_site_bytes(self, final_bytes: bytes, site: dict[str, Any]) -> dict[str, Any]:
        rel = site["file_offset"] - self.text_file_off
        raw = final_bytes[rel : rel + site["length"]]
        out = {k: v for k, v in site.items() if k != "patch_off"}
        out["bytes_hex"] = raw.hex()
        return out


def build_elf_image(
    *,
    plt_names: list[str] | None = None,
    rodata_payload: bytes = b"revium-r41816-rodata\x00",
    data_payload: bytes = b"",
    code_builder: Any,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    plt_names = plt_names or []
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
    rx_span = 0x2000
    rw_file, rw_va = rx_file + rx_span, rx_va + rx_span

    plt_stride = 16
    plt_area_size = align_up(max(len(plt_names) * plt_stride, 0x10), 0x100) if plt_names else 0
    plt_sec_va = rx_va
    text_va = rx_va + plt_area_size
    text_file = rx_file + plt_area_size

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

    code, entry_va, fdes, symbols, fns = code_builder(text_va, text_file, plt_thunks, ro_va, data_va)
    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text exceeded 8 KiB: {rx_size:#x}"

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
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, text_file, len(code), 0, 0, 16, 0))
    blobs.append((text_file, code))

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

    return bytes(buf), {
        "abi": "sysv_amd64",
        "format": "elf64",
        "base_va": ELF_BASE_VA,
        "entry_va": hex(entry_va),
        "functions": fns,
        "plt_thunks": {k: hex(v) for k, v in plt_thunks.items()},
        "plt_slots": {k: hex(v) for k, v in plt_slots.items()},
        "needed_libraries": list(needed) if plt_names else [],
    }


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]] | None = None,
    code_builder: Any,
) -> tuple[bytes, dict[str, Any]]:
    imports = imports or []
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x2000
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

    code, entry_va, pdata_vas, fns = code_builder(text_va, PE_TEXT_FILE, iat_slots, rdata_va)
    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 2 pages"

    rdata = bytearray(b"revium-r41816-pe\x00\x00\x00\x00")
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
    import_meta: list[dict[str, str]] = []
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
            for j, fn in enumerate(funcs):
                import_meta.append({
                    "library": dll_name,
                    "name": fn,
                    "slot": hex(PE_IMAGE_BASE + iat_rva + j * 8),
                })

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

    return bytes(buf), {
        "abi": "win64",
        "format": "pe32+",
        "base_va": PE_IMAGE_BASE,
        "entry_va": hex(entry_va),
        "functions": fns,
        "imports": import_meta,
        "iat_slots": {k: hex(v) for k, v in iat_slots.items() if "!" in k},
    }


def _add_elf_fn(
    a: Asm,
    name: str,
    body: Any,
    fdes: list[tuple[int, int]],
    syms: list[tuple[str, int, int]],
    *,
    gap_after: int = 0,
) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    foff = a.file_off()
    extra = body()
    end = a.va()
    size = end - start
    fdes.append((start, size))
    syms.append((name, start, size))
    if gap_after:
        a.gap(gap_after)
    info: dict[str, Any] = {
        "va": start,
        "va_hex": hex(start),
        "file_offset": foff,
        "size": size,
        "end_va": end,
        "end_va_hex": hex(end),
    }
    if isinstance(extra, dict):
        info.update(extra)
    return info


def _add_pe_fn(
    a: Asm,
    name: str,
    body: Any,
    pdata: list[tuple[int, int]],
    *,
    gap_after: int = 0,
) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    foff = a.file_off()
    extra = body()
    end = a.va()
    pdata.append((start, end))
    if gap_after:
        a.gap(gap_after)
    info: dict[str, Any] = {
        "va": start,
        "va_hex": hex(start),
        "file_offset": foff,
        "size": end - start,
        "end_va": end,
        "end_va_hex": hex(end),
    }
    if isinstance(extra, dict):
        info.update(extra)
    return info


# ---------------------------------------------------------------------------
# P1: Batch parity (shared callee, escaped stack frame, diagnostic stop)
# ---------------------------------------------------------------------------

def build_p1_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = plt["ext_fill"]

        def _leaf_pure() -> dict[str, Any]:
            a.emit(b"\x8d\x47\x07")  # lea eax, [rdi+7]
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _shared_helper() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.call("leaf_pure")
            a.emit(b"\x83\xc0\x03")  # add eax, 3
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _root_a() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")
            a.emit(b"\x48\x83\xec\x18")
            a.emit(b"\x48\x89\x7c\x24\x08")                          # spill [-16, -8)
            a.emit(b"\x48\xc7\x44\x24\x10\x07\x00\x00\x00")          # outparam [-8, 0)
            a.emit(b"\x48\x8d\x7c\x24\x10")                          # lea rdi, [rsp+0x10]
            a.call(ext_fill)
            a.emit(b"\x48\x8b\x7c\x24\x08")                          # mov rdi, [rsp+0x08]
            a.call("shared_helper")
            a.emit(b"\x48\x8b\x4c\x24\x10")                          # mov rcx, [rsp+0x10]
            a.emit(b"\x48\x01\xc8")                                  # add rax, rcx
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {"expected_status": "ready", "obj_low_start": -16, "obj_high_start": -8}

        def _root_b() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.emit(b"\x85\xff")                                      # test edi, edi
            a.jz("root_b_zero")
            a.call("shared_helper")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            a.label("root_b_zero")
            a.emit(b"\xb8\x2a\x00\x00\x00")                          # mov eax, 42
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _root_diag() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")
            stop = a.emit(b"\x0f\xa2")                               # cpuid
            a.emit(b"\xc3")
            return {"expected_status": "partial", "stop_site": stop}

        fns["leaf_pure"] = _add_elf_fn(a, "leaf_pure", _leaf_pure, fdes, syms)
        fns["shared_helper"] = _add_elf_fn(a, "shared_helper", _shared_helper, fdes, syms)
        fns["root_a"] = _add_elf_fn(a, "root_a", _root_a, fdes, syms)
        fns["root_b"] = _add_elf_fn(a, "root_b", _root_b, fdes, syms)
        fns["root_diag"] = _add_elf_fn(a, "root_diag", _root_diag, fdes, syms)
        final = a.finalize()
        fns["root_diag"]["stop_site"] = a.refresh_site_bytes(final, fns["root_diag"]["stop_site"])
        return final, fns["root_a"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_fill"], code_builder=builder)


def build_p1_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_fill = iat["TESTDLL.dll!ext_fill"]

        def _leaf_pure() -> dict[str, Any]:
            a.emit(b"\x8d\x41\x07")  # lea eax, [rcx+7]
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _shared_helper() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.call("leaf_pure")
            a.emit(b"\x83\xc0\x03")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _root_a() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")
            a.emit(b"\x48\x89\x4c\x24\x20")                          # spill [-24, -16)
            a.emit(b"\x48\xc7\x44\x24\x28\x07\x00\x00\x00")          # outparam [-16, -8)
            a.emit(b"\x48\x8d\x4c\x24\x28")
            a.call_iat(ext_fill)
            a.emit(b"\x48\x8b\x4c\x24\x20")
            a.call("shared_helper")
            a.emit(b"\x48\x8b\x4c\x24\x28")
            a.emit(b"\x48\x01\xc8")
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {"expected_status": "ready", "obj_low_start": -24, "obj_high_start": -16}

        def _root_b() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\x85\xc9")                                      # test ecx, ecx
            a.jz("root_b_zero")
            a.call("shared_helper")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            a.label("root_b_zero")
            a.emit(b"\xb8\x2a\x00\x00\x00")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"expected_status": "ready"}

        def _root_diag() -> dict[str, Any]:
            stop = a.emit(b"\x0f\xa2")                               # cpuid
            a.emit(b"\xc3")
            return {"expected_status": "partial", "stop_site": stop}

        fns["leaf_pure"] = _add_pe_fn(a, "leaf_pure", _leaf_pure, pdata)
        fns["shared_helper"] = _add_pe_fn(a, "shared_helper", _shared_helper, pdata)
        fns["root_a"] = _add_pe_fn(a, "root_a", _root_a, pdata)
        fns["root_b"] = _add_pe_fn(a, "root_b", _root_b, pdata)
        fns["root_diag"] = _add_pe_fn(a, "root_diag", _root_diag, pdata)
        final = a.finalize()
        fns["root_diag"]["stop_site"] = a.refresh_site_bytes(final, fns["root_diag"]["stop_site"])
        return final, fns["root_a"]["va"], pdata, fns

    return build_pe_image(imports=[("TESTDLL.dll", ["ext_fill"])], code_builder=builder)


# ---------------------------------------------------------------------------
# P2: Cache invalidation twin (exactly 1 byte changed: +7 -> +9)
# ---------------------------------------------------------------------------

def build_p2_elf(delta: int) -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        def _leaf_add_k() -> dict[str, Any]:
            mut = a.emit(bytes([0x8D, 0x47, delta & 0xFF]))          # lea eax, [rdi+delta]
            a.emit(b"\xc3")
            return {"delta": delta, "mut_site": mut}

        def _caller_root() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.call("leaf_add_k")
            a.emit(b"\x83\xc0\x05")                                  # add eax, 5
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"expected_formula": f"x + {delta + 5}"}

        fns["leaf_add_k"] = _add_elf_fn(a, "leaf_add_k", _leaf_add_k, fdes, syms)
        fns["caller_root"] = _add_elf_fn(a, "caller_root", _caller_root, fdes, syms)
        return a.finalize(), fns["caller_root"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_p2_pe(delta: int) -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        def _leaf_add_k() -> dict[str, Any]:
            mut = a.emit(bytes([0x8D, 0x41, delta & 0xFF]))          # lea eax, [rcx+delta]
            a.emit(b"\xc3")
            return {"delta": delta, "mut_site": mut}

        def _caller_root() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.call("leaf_add_k")
            a.emit(b"\x83\xc0\x05")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"expected_formula": f"x + {delta + 5}"}

        fns["leaf_add_k"] = _add_pe_fn(a, "leaf_add_k", _leaf_add_k, pdata)
        fns["caller_root"] = _add_pe_fn(a, "caller_root", _caller_root, pdata)
        return a.finalize(), fns["caller_root"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


# ---------------------------------------------------------------------------
# P3: Budget & cancellation chain (many blocks & callees)
# ---------------------------------------------------------------------------

def build_p3_elf(n_stages: int = 12) -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        for i in range(n_stages):
            def _make_stage(idx: int) -> Any:
                def _stage() -> dict[str, Any]:
                    a.emit(b"\x48\x83\xec\x08")
                    a.emit(b"\x85\xff")
                    a.jz(f"s{idx}_alt")
                    a.emit(bytes([0x8D, 0x47, (idx + 1) & 0x7F]))
                    a.emit(b"\x83\xc0\x01")
                    a.emit(b"\x83\xc0\x02")
                    if idx > 0:
                        a.call(f"stage_{idx - 1}")
                    a.emit(b"\x48\x83\xc4\x08")
                    a.emit(b"\xc3")
                    a.label(f"s{idx}_alt")
                    a.emit(struct.pack("<B", 0xB8) + struct.pack("<I", idx + 100))
                    a.emit(b"\x48\x83\xc4\x08")
                    a.emit(b"\xc3")
                    return {"stage": idx}
                return _stage

            fns[f"stage_{i}"] = _add_elf_fn(a, f"stage_{i}", _make_stage(i), fdes, syms)

        def _budget_root() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            for k in range(n_stages):
                a.emit(b"\x83\xff" + bytes([k & 0x7F]))  # cmp edi, k
                a.jz(f"br_hit_{k}")
            a.label("br_default")
            a.call(f"stage_{n_stages - 1}")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            for k in range(n_stages):
                a.label(f"br_hit_{k}")
                a.call(f"stage_{k}")
                a.emit(b"\x83\xc0\x03")
                a.emit(b"\x48\x83\xc4\x08")
                a.emit(b"\xc3")
            return {"stages": n_stages}

        fns["budget_root"] = _add_elf_fn(a, "budget_root", _budget_root, fdes, syms)
        return a.finalize(), fns["budget_root"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_p3_pe(n_stages: int = 12) -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        for i in range(n_stages):
            def _make_stage(idx: int) -> Any:
                def _stage() -> dict[str, Any]:
                    a.emit(b"\x48\x83\xec\x28")
                    a.emit(b"\x85\xc9")
                    a.jz(f"s{idx}_alt")
                    a.emit(bytes([0x8D, 0x41, (idx + 1) & 0x7F]))
                    a.emit(b"\x83\xc0\x01")
                    a.emit(b"\x83\xc0\x02")
                    if idx > 0:
                        a.call(f"stage_{idx - 1}")
                    a.emit(b"\x48\x83\xc4\x28")
                    a.emit(b"\xc3")
                    a.label(f"s{idx}_alt")
                    a.emit(struct.pack("<B", 0xB8) + struct.pack("<I", idx + 100))
                    a.emit(b"\x48\x83\xc4\x28")
                    a.emit(b"\xc3")
                    return {"stage": idx}
                return _stage

            fns[f"stage_{i}"] = _add_pe_fn(a, f"stage_{i}", _make_stage(i), pdata)

        def _budget_root() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            for k in range(n_stages):
                a.emit(b"\x83\xf9" + bytes([k & 0x7F]))  # cmp ecx, k
                a.jz(f"br_hit_{k}")
            a.label("br_default")
            a.call(f"stage_{n_stages - 1}")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            for k in range(n_stages):
                a.label(f"br_hit_{k}")
                a.call(f"stage_{k}")
                a.emit(b"\x83\xc0\x03")
                a.emit(b"\x48\x83\xc4\x28")
                a.emit(b"\xc3")
            return {"stages": n_stages}

        fns["budget_root"] = _add_pe_fn(a, "budget_root", _budget_root, pdata)
        return a.finalize(), fns["budget_root"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


# ---------------------------------------------------------------------------
# P4: K3-like large partial function (lower-VA unrelated callees + cpuid stop)
# ---------------------------------------------------------------------------

def build_p4_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        for i in range(3):
            def _make_callee(idx: int) -> Any:
                def _c() -> dict[str, Any]:
                    a.emit(b"\xf3\x0f\x1e\xfa")
                    a.emit(bytes([0x8D, 0x47, idx + 1]))
                    for _ in range(8):
                        a.emit(b"\x83\xc0\x01")
                    a.emit(b"\xc3")
                    return {"unrelated_lower_callee": True}
                return _c
            fns[f"callee_low_{i}"] = _add_elf_fn(a, f"callee_low_{i}", _make_callee(i), fdes, syms)

        def _root_k3_like() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")
            a.emit(b"\x48\x83\xec\x18")
            a.emit(b"\x48\x89\x7c\x24\x08")
            for i in range(3):
                a.call(f"callee_low_{i}")
                a.emit(b"\x83\xc0\x02")
            stop = a.emit(b"\x0f\xa2")  # cpuid: exact ABI/opaque stop site
            a.emit(b"\x48\x8b\x44\x24\x08")
            a.emit(b"\x48\x83\xc4\x18")
            a.emit(b"\xc3")
            return {
                "expected_status": "partial",
                "stop_site": stop,
                "stop_mnemonic": "cpuid",
                "lower_callees": [f"callee_low_{i}" for i in range(3)],
            }

        fns["root_k3_like"] = _add_elf_fn(a, "root_k3_like", _root_k3_like, fdes, syms)
        final = a.finalize()
        fns["root_k3_like"]["stop_site"] = a.refresh_site_bytes(final, fns["root_k3_like"]["stop_site"])
        fns["root_k3_like"]["lower_callee_vas"] = [fns[f"callee_low_{i}"]["va_hex"] for i in range(3)]
        return final, fns["root_k3_like"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_p4_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        for i in range(3):
            def _make_callee(idx: int) -> Any:
                def _c() -> dict[str, Any]:
                    a.emit(bytes([0x8D, 0x41, idx + 1]))
                    for _ in range(8):
                        a.emit(b"\x83\xc0\x01")
                    a.emit(b"\xc3")
                    return {"unrelated_lower_callee": True}
                return _c
            fns[f"callee_low_{i}"] = _add_pe_fn(a, f"callee_low_{i}", _make_callee(i), pdata)

        def _root_k3_like() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x38")
            a.emit(b"\x48\x89\x4c\x24\x20")
            for i in range(3):
                a.call(f"callee_low_{i}")
                a.emit(b"\x83\xc0\x02")
            stop = a.emit(b"\x0f\xa2")  # cpuid
            a.emit(b"\x48\x8b\x44\x24\x20")
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            return {
                "expected_status": "partial",
                "stop_site": stop,
                "stop_mnemonic": "cpuid",
                "lower_callees": [f"callee_low_{i}" for i in range(3)],
            }

        fns["root_k3_like"] = _add_pe_fn(a, "root_k3_like", _root_k3_like, pdata)
        final = a.finalize()
        fns["root_k3_like"]["stop_site"] = a.refresh_site_bytes(final, fns["root_k3_like"]["stop_site"])
        fns["root_k3_like"]["lower_callee_vas"] = [fns[f"callee_low_{i}"]["va_hex"] for i in range(3)]
        return final, fns["root_k3_like"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


# ---------------------------------------------------------------------------
# P5: PE32+ import DLL module names (C3-like) & ELF64 negative control
# ---------------------------------------------------------------------------

def build_p5_pe_imports_and_c3() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}
        ext_target = iat["TESTDLL.dll!ext_target"]
        aux_helper = iat["AUXDLL.dll!aux_helper"]

        def _fn_c3_like() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            c1 = a.call_iat(ext_target)
            c2 = a.call_iat(aux_helper)
            ind = a.emit(b"\x41\xff\xd0")  # call r8 (unresolved indirect)
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {
                "iat_calls": [
                    {"site": c1, "library": "TESTDLL.dll", "symbol": "ext_target", "slot": hex(ext_target)},
                    {"site": c2, "library": "AUXDLL.dll", "symbol": "aux_helper", "slot": hex(aux_helper)},
                ],
                "indirect_call_site": ind,
            }

        fns["fn_c3_like"] = _add_pe_fn(a, "fn_c3_like", _fn_c3_like, pdata)
        final = a.finalize()
        for item in fns["fn_c3_like"]["iat_calls"]:
            item["site"] = a.refresh_site_bytes(final, item["site"])
        fns["fn_c3_like"]["indirect_call_site"] = a.refresh_site_bytes(final, fns["fn_c3_like"]["indirect_call_site"])
        return final, fns["fn_c3_like"]["va"], pdata, fns

    return build_pe_image(
        imports=[("TESTDLL.dll", ["ext_target"]), ("AUXDLL.dll", ["aux_helper"])],
        code_builder=builder,
    )


def build_p5_elf_unresolved() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}
        ext_target = plt["ext_target"]

        def _fn_elf_unresolved() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")
            a.emit(b"\x48\x83\xec\x08")
            c1 = a.call(ext_target)
            ind = a.emit(b"\x41\xff\xd0")  # call r8 (unresolved indirect)
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"plt_call_site": c1, "indirect_call_site": ind}

        fns["fn_elf_unresolved"] = _add_elf_fn(a, "fn_elf_unresolved", _fn_elf_unresolved, fdes, syms)
        final = a.finalize()
        fns["fn_elf_unresolved"]["plt_call_site"] = a.refresh_site_bytes(final, fns["fn_elf_unresolved"]["plt_call_site"])
        fns["fn_elf_unresolved"]["indirect_call_site"] = a.refresh_site_bytes(final, fns["fn_elf_unresolved"]["indirect_call_site"])
        return final, fns["fn_elf_unresolved"]["va"], fdes, syms, fns

    return build_elf_image(plt_names=["ext_target"], code_builder=builder)


# ---------------------------------------------------------------------------
# P6: Intervals, overlapping/shared cold fragment, padded exclusive ends, xrefs
# ---------------------------------------------------------------------------

def build_p6_elf() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _plt: dict[str, int], _ro: int, _rw: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns: dict[str, Any] = {}

        def _cold_shared_frag() -> dict[str, Any]:
            a.emit(b"\xb8\x63\x00\x00\x00")  # mov eax, 99
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"role": "shared_cold_fragment"}

        def _fn_leaf_target() -> dict[str, Any]:
            a.emit(b"\xf3\x0f\x1e\xfa")      # 4 bytes
            interior = a.emit(b"\x8d\x47\x0b")  # lea eax, [rdi+11]
            a.emit(b"\xc3")
            return {"role": "callee_target", "interior_va": interior["va"], "interior_va_hex": interior["va_hex"]}

        def _fn_owner_a() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.emit(b"\x85\xff")
            br = a.jz("cold_shared_frag")
            c1 = a.call("fn_leaf_target")
            a.emit(b"\x83\xc0\x01")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"role": "owner_a", "branch_to_cold": br, "call_to_leaf": c1}

        def _fn_owner_b() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x08")
            a.emit(b"\x85\xf6")
            br = a.jz("cold_shared_frag")
            c1 = a.call("fn_leaf_target")
            a.emit(b"\x83\xc0\x02")
            a.emit(b"\x48\x83\xc4\x08")
            a.emit(b"\xc3")
            return {"role": "owner_b", "branch_to_cold": br, "call_to_leaf": c1}

        fns["cold_shared_frag"] = _add_elf_fn(a, "cold_shared_frag", _cold_shared_frag, fdes, syms, gap_after=16)
        fns["fn_leaf_target"] = _add_elf_fn(a, "fn_leaf_target", _fn_leaf_target, fdes, syms, gap_after=16)
        fns["fn_owner_a"] = _add_elf_fn(a, "fn_owner_a", _fn_owner_a, fdes, syms, gap_after=16)
        fns["fn_owner_b"] = _add_elf_fn(a, "fn_owner_b", _fn_owner_b, fdes, syms, gap_after=16)
        final = a.finalize()
        for nm in ("fn_owner_a", "fn_owner_b"):
            fns[nm]["branch_to_cold"] = a.refresh_site_bytes(final, fns[nm]["branch_to_cold"])
            fns[nm]["call_to_leaf"] = a.refresh_site_bytes(final, fns[nm]["call_to_leaf"])
        return final, fns["fn_owner_a"]["va"], fdes, syms, fns

    return build_elf_image(code_builder=builder)


def build_p6_pe() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, text_file: int, _iat: dict[str, int], _rdata: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns: dict[str, Any] = {}

        def _cold_shared_frag() -> dict[str, Any]:
            a.emit(b"\xb8\x63\x00\x00\x00")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"role": "shared_cold_fragment"}

        def _fn_leaf_target() -> dict[str, Any]:
            a.emit(b"\x90\x90\x90\x90")
            interior = a.emit(b"\x8d\x41\x0b")  # lea eax, [rcx+11]
            a.emit(b"\xc3")
            return {"role": "callee_target", "interior_va": interior["va"], "interior_va_hex": interior["va_hex"]}

        def _fn_owner_a() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\x85\xc9")
            br = a.jz("cold_shared_frag")
            c1 = a.call("fn_leaf_target")
            a.emit(b"\x83\xc0\x01")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"role": "owner_a", "branch_to_cold": br, "call_to_leaf": c1}

        def _fn_owner_b() -> dict[str, Any]:
            a.emit(b"\x48\x83\xec\x28")
            a.emit(b"\x85\xd2")
            br = a.jz("cold_shared_frag")
            c1 = a.call("fn_leaf_target")
            a.emit(b"\x83\xc0\x02")
            a.emit(b"\x48\x83\xc4\x28")
            a.emit(b"\xc3")
            return {"role": "owner_b", "branch_to_cold": br, "call_to_leaf": c1}

        fns["cold_shared_frag"] = _add_pe_fn(a, "cold_shared_frag", _cold_shared_frag, pdata, gap_after=16)
        fns["fn_leaf_target"] = _add_pe_fn(a, "fn_leaf_target", _fn_leaf_target, pdata, gap_after=16)
        fns["fn_owner_a"] = _add_pe_fn(a, "fn_owner_a", _fn_owner_a, pdata, gap_after=16)
        fns["fn_owner_b"] = _add_pe_fn(a, "fn_owner_b", _fn_owner_b, pdata, gap_after=16)
        final = a.finalize()
        for nm in ("fn_owner_a", "fn_owner_b"):
            fns[nm]["branch_to_cold"] = a.refresh_site_bytes(final, fns[nm]["branch_to_cold"])
            fns[nm]["call_to_leaf"] = a.refresh_site_bytes(final, fns[nm]["call_to_leaf"])
        return final, fns["fn_owner_a"]["va"], pdata, fns

    return build_pe_image(code_builder=builder)


def _diff_offsets(a: bytes, b: bytes) -> list[int]:
    assert len(a) == len(b), f"twin size mismatch: {len(a)} != {len(b)}"
    return [i for i in range(len(a)) if a[i] != b[i]]


def generate_all(out_dir: Path, reference_path: Path | None) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    builders: list[tuple[str, Any]] = [
        ("p1_batch_parity.elf", build_p1_elf),
        ("p1_batch_parity.pe", build_p1_pe),
        ("p2_cache_invalidation.elf", lambda: build_p2_elf(7)),
        ("p2_cache_invalidation_mutated.elf", lambda: build_p2_elf(9)),
        ("p2_cache_invalidation.pe", lambda: build_p2_pe(7)),
        ("p2_cache_invalidation_mutated.pe", lambda: build_p2_pe(9)),
        ("p3_cancel_budget.elf", build_p3_elf),
        ("p3_cancel_budget.pe", build_p3_pe),
        ("p4_k3_like_partial.elf", build_p4_elf),
        ("p4_k3_like_partial.pe", build_p4_pe),
        ("p5_pe_imports_and_c3.pe", build_p5_pe_imports_and_c3),
        ("p5_elf_unresolved.elf", build_p5_elf_unresolved),
        ("p6_intervals_and_xrefs.elf", build_p6_elf),
        ("p6_intervals_and_xrefs.pe", build_p6_pe),
    ]
    raw_map: dict[str, bytes] = {}
    fixtures_meta: dict[str, Any] = {}
    for fname, fn in builders:
        data, meta = fn()
        (out_dir / fname).write_bytes(data)
        raw_map[fname] = data
        meta["file"] = fname
        meta["sha256"] = sha256_bytes(data)
        meta["size"] = len(data)
        fixtures_meta[fname] = meta

    elf_diffs = _diff_offsets(raw_map["p2_cache_invalidation.elf"], raw_map["p2_cache_invalidation_mutated.elf"])
    pe_diffs = _diff_offsets(raw_map["p2_cache_invalidation.pe"], raw_map["p2_cache_invalidation_mutated.pe"])
    assert len(elf_diffs) == 1, f"expected 1-byte ELF diff, got {elf_diffs}"
    assert len(pe_diffs) == 1, f"expected 1-byte PE diff, got {pe_diffs}"

    ref: dict[str, Any] = {
        "suite": "r4.18.16",
        "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "mutation_diffs": {
            "elf_byte_offset": elf_diffs[0],
            "pe_byte_offset": pe_diffs[0],
        },
        "fixtures": fixtures_meta,
        "real_world": {
            "minigzip_path": "target/r410/minigzip",
            "lua_path": "target/r410/lua",
            "scope_tsv": "evaluation/reviews/r41811-function-scope.tsv",
            "k3": {
                "image_sha256": "0563abb018a16142f86d976bc5d5196a0d5bb52a06b266c556594609f7053973",
                "root_va": "0x4046c0",
                "stop_va": "0x404760",
                "forbidden_notice_substrings": ["truncated"],
            },
            "c3": {
                "image_path": "target/r41812-fixtures/r6_imports_unresolved.exe",
                "image_sha256": "d7ac972f702d20bf1678879fb238ae949c2f1b3e7fc34688fb67c99f8696b358",
                "root_va": "0x140001000",
                "iat_call_va": "0x140001004",
                "iat_slot_va": "0x140003000",
                "library": "TESTDLL.dll",
                "symbol": "ext_target",
                "indirect_call_va": "0x14000100d",
            },
        },
    }

    if reference_path is not None:
        reference_path.parent.mkdir(parents=True, exist_ok=True)
        reference_path.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
    return ref


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.16 blind control fixtures.")
    parser.add_argument("--out", "--out-dir", dest="out_dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true", help="Alias; reference is always written when --reference is set")
    args = parser.parse_args()

    ref = generate_all(args.out_dir, args.reference)
    print(f"Generated {len(ref['fixtures'])} fixtures in {args.out_dir}")
    print(f"Wrote reference ground truth to {args.reference}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
