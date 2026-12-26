#!/usr/bin/env python3
"""Deterministic generator for R4.18.17 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, non-executed ELF64 (SysV AMD64) and PE32+ (Win64) binaries
with exact hand-assembled x86-64 machine code bytes and `.rodata`/`.rdata`
constants into `--out` (default: `target/r41817-fixtures/`), and writes
withheld ground-truth expectations and truth vectors to `--reference`
(default: `evaluation/r41817/reference.json`).

Fixtures generated (14 binaries total, 7 ELF64 + 7 PE32+ pairs):
  1. g1_int_mem_alu.{elf,pe}      — int/mem ALU, test [mem], cdqe, mul r64, shr word [mem] + negatives
  2. g2_shifts_rotates.{elf,pe}   — shl/shr/sar/rol/ror widths, count masking, 0-count + undefined-flag negatives
  3. g3_knownbits_width.{elf,pe}  — 32-bit zero-ext mask elision, or/and, wrapping add, narrow al/ax/ah writes
  4. g4_sse_scalar.{elf,pe}       — movsd load/rodata/reg/store, pxor+movups, comisd/ucomisd, cvt, arith + negatives
  5. g5_movsxd_mixed_mem.{elf,pe} — movsxd 4B indexed read, movzx, RO table load, imul, lea + RW/alias negatives
  6. g6_flags_cmov_setcc.{elf,pe} — setcc, cmovcc (incl. 32-bit false zero-ext), narrow cmp, test ah + negatives
  7. g7_nop_stack_stops.{elf,pe}  — multi-byte nop, xchg ax,ax + unclosed [rsp], non-FP rbp, call barrier negatives
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41817-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_MIN_ANALYSIS_VERSION = 24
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
    """Minimal x86-64 assembler with rel32 / RIP-relative fixups and span tracking."""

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
            "file": foff,
            "len": len(data),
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
            "file": foff,
            "len": len(op) + 4,
            "patch_off": patch,
        }

    def rip_insn(self, prefix_and_modrm: bytes, target_va: int) -> dict[str, Any]:
        """Emit an instruction ending in a 4-byte RIP-relative disp32."""
        return self._rel32(prefix_and_modrm, target_va)

    def call(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe8", target)

    def call_iat(self, slot_va: int) -> dict[str, Any]:
        return self._rel32(b"\xff\x15", slot_va)

    def jmp(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe9", target)

    def jcc(self, op2: bytes, target: str | int) -> dict[str, Any]:
        return self._rel32(op2, target)

    def je(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x84", target)

    def jne(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x85", target)

    def jo(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x80", target)

    def js(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x88", target)

    def ja(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x87", target)

    def finalize(self) -> bytes:
        for patch, target, next_va in self.fixups:
            tva = self.labels[target] if isinstance(target, str) else target
            disp = tva - next_va
            if not (-(1 << 31) <= disp < (1 << 31)):
                raise ValueError(f"rel32 overflow for {target}: {disp}")
            struct.pack_into("<i", self.buf, patch, disp)
        return bytes(self.buf)

    def refresh_span(self, final_bytes: bytes, span: dict[str, Any]) -> dict[str, Any]:
        rel = span["file"] - self.text_file_off
        raw = final_bytes[rel : rel + span["len"]]
        out = {k: v for k, v in span.items() if k != "patch_off"}
        out["bytes_hex"] = raw.hex()
        return out


def build_elf_image(
    *,
    plt_names: list[str] | None = None,
    rodata_payload: bytes = b"revium-r41817-ro\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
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
    data_bytes = data_payload or (b"\x00" * 64)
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
        "rodata_va": hex(ro_va),
        "data_va": hex(data_va),
        "functions": fns,
        "plt_thunks": {k: hex(v) for k, v in plt_thunks.items()},
    }


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]] | None = None,
    rdata_payload: bytes = b"revium-r41817-pe\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    data_payload: bytes = b"",
    code_builder: Any,
) -> tuple[bytes, dict[str, Any]]:
    imports = imports or []
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x2000
    data_rva = rdata_rva + 0x1000
    rdata_va = PE_IMAGE_BASE + rdata_rva
    data_va = PE_IMAGE_BASE + data_rva

    rdata_aligned = align_up(len(rdata_payload), 16)
    data_bytes = data_payload or (b"\x00" * 64)
    data_aligned = align_up(len(data_bytes), 16)
    iat_base_off = data_aligned

    iat_slots: dict[str, int] = {}
    iat_layout: list[tuple[str, list[str], int]] = []
    cur_iat_off = iat_base_off
    for dll_name, funcs in imports:
        iat_rva = data_rva + cur_iat_off
        iat_layout.append((dll_name, funcs, iat_rva))
        for i, fname in enumerate(funcs):
            slot_va = PE_IMAGE_BASE + iat_rva + i * 8
            iat_slots[f"{dll_name}!{fname}"] = slot_va
            if fname not in iat_slots:
                iat_slots[fname] = slot_va
        cur_iat_off += 8 * (len(funcs) + 1)

    code, entry_va, pdata_vas, fns = code_builder(text_va, PE_TEXT_FILE, iat_slots, rdata_va, data_va)
    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 2 pages"

    rdata = bytearray(rdata_payload)
    rdata.extend(b"\x00" * (rdata_aligned - len(rdata)))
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

    data_sec = bytearray(data_bytes)
    data_sec.extend(b"\x00" * (cur_iat_off - len(data_sec)))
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
        directories[IMAGE_DIRECTORY_ENTRY_IAT] = (data_rva + iat_base_off, cur_iat_off - iat_base_off)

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
        "rodata_va": hex(rdata_va),
        "data_va": hex(data_va),
        "functions": fns,
        "imports": import_meta,
    }


def _add_fn(
    a: Asm,
    name: str,
    body: Any,
    is_pe: bool,
    fdes_or_pdata: list[tuple[int, int]],
    syms: list[tuple[str, int, int]] | None = None,
) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    foff = a.file_off()
    extra = body()
    end = a.va()
    size = end - start
    fdes_or_pdata.append((start, end if is_pe else size))
    if syms is not None:
        syms.append((name, start, size))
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


def _build_pair(builder_fn: Any, *, plt_names: list[str] | None = None, imports: list[tuple[str, list[str]]] | None = None, rodata: bytes | None = None, data: bytes | None = None) -> tuple[tuple[bytes, dict[str, Any]], tuple[bytes, dict[str, Any]]]:
    ro = rodata if rodata is not None else (b"\x00" * 64)
    rw = data if data is not None else (b"\x00" * 64)

    def elf_cb(text_va: int, text_file: int, plt: dict[str, int], ro_va: int, rw_va: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns, entry_name = builder_fn(a, False, plt, ro_va, rw_va, fdes, syms)
        final = a.finalize()
        for finfo in fns.values():
            for sk in ("key_spans", "negative_spans"):
                if sk in finfo:
                    finfo[sk] = [a.refresh_span(final, sp) for sp in finfo[sk]]
        return final, fns[entry_name]["va"], fdes, syms, fns

    def pe_cb(text_va: int, text_file: int, iat: dict[str, int], rdata_va: int, data_va: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns, entry_name = builder_fn(a, True, iat, rdata_va, data_va, pdata, None)
        final = a.finalize()
        for finfo in fns.values():
            for sk in ("key_spans", "negative_spans"):
                if sk in finfo:
                    finfo[sk] = [a.refresh_span(final, sp) for sp in finfo[sk]]
        return final, fns[entry_name]["va"], pdata, fns

    elf = build_elf_image(plt_names=plt_names, rodata_payload=ro, data_payload=rw, code_builder=elf_cb)
    pe = build_pe_image(imports=imports, rdata_payload=ro, data_payload=rw, code_builder=pe_cb)
    return elf, pe


# ---------------------------------------------------------------------------
# G1: Unified Int/Mem ALU, test [mem], imm, cdqe, mul r64, shr word [mem], imm
# ---------------------------------------------------------------------------

def g1_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    # ModRM base encoding for arg1: rdi=7 (SysV), rcx=1 (Win64)
    rm_b = 1 if is_pe else 7
    mov_eax_arg2 = b"\x89\xd0" if is_pe else b"\x89\xf0"  # mov eax, edx / esi
    mov_rax_arg2 = b"\x48\x89\xd0" if is_pe else b"\x48\x89\xf0"  # mov rax, rdx / rsi
    mul_arg1 = b"\x48\xf7\xe1" if is_pe else b"\x48\xf7\xe7"  # mul rcx / rdi

    def _test_mem_imm() -> dict[str, Any]:
        sp_test = a.emit(bytes([0xF6, 0x40 | rm_b, 0x08, 0x04]))  # test byte [arg1+8], 4
        a.je("g1_tmi_zero")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        a.label("g1_tmi_zero")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp_test]}

    def _alu_mem_ops() -> dict[str, Any]:
        a.emit(mov_rax_arg2)
        sp_add64 = a.emit(bytes([0x48, 0x03, rm_b]))                # add rax, [arg1]
        sp_sub64 = a.emit(bytes([0x48, 0x2B, 0x40 | rm_b, 0x08]))   # sub rax, [arg1+8]
        sp_xor64 = a.emit(bytes([0x48, 0x33, 0x40 | rm_b, 0x10]))   # xor rax, [arg1+16]
        sp_add32 = a.emit(bytes([0x03, 0x40 | rm_b, 0x18]))         # add eax, [arg1+24]
        a.emit(b"\xc3")
        return {
            "kind": "positive",
            "expected_flow": "Ready",
            "key_spans": [sp_add64, sp_sub64, sp_xor64, sp_add32],
        }

    def _cdqe_and_mul() -> dict[str, Any]:
        a.emit(mov_eax_arg2)
        sp_cdqe = a.emit(b"\x48\x98")  # cdqe
        sp_mul = a.emit(mul_arg1)      # mul arg1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp_cdqe, sp_mul]}

    def _shr_word_mem() -> dict[str, Any]:
        sp_shr = a.emit(bytes([0x66, 0xC1, 0x68 | rm_b, 0x04, 0x03]))  # shr word [arg1+4], 3
        a.emit(bytes([0x0F, 0xB7, 0x40 | rm_b, 0x04]))                 # movzx eax, word [arg1+4]
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp_shr]}

    def _neg_lock_add() -> dict[str, Any]:
        sp = a.emit(bytes([0xF0, 0x48, 0x01, rm_b]))  # lock add [arg1], rax
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "lock_prefix", "negative_spans": [sp]}

    def _neg_fs_add() -> dict[str, Any]:
        sp = a.emit(bytes([0x64, 0x48, 0x03, rm_b]))  # fs: add rax, [arg1]
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "fs_segment_override", "negative_spans": [sp]}

    def _neg_rodata_write() -> dict[str, Any]:
        a.rip_insn(b"\x48\x8d\x05", ro_va)                          # lea rax, [rip+ro_va]
        sp = a.emit(b"\x48\xc7\x00\x01\x00\x00\x00")                # mov qword [rax], 1
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "rodata_write", "negative_spans": [sp]}

    fns["fn_test_mem_imm"] = _add_fn(a, "fn_test_mem_imm", _test_mem_imm, is_pe, meta, syms)
    fns["fn_alu_mem_ops"] = _add_fn(a, "fn_alu_mem_ops", _alu_mem_ops, is_pe, meta, syms)
    fns["fn_cdqe_and_mul"] = _add_fn(a, "fn_cdqe_and_mul", _cdqe_and_mul, is_pe, meta, syms)
    fns["fn_shr_word_mem"] = _add_fn(a, "fn_shr_word_mem", _shr_word_mem, is_pe, meta, syms)
    fns["neg_lock_add"] = _add_fn(a, "neg_lock_add", _neg_lock_add, is_pe, meta, syms)
    fns["neg_fs_add"] = _add_fn(a, "neg_fs_add", _neg_fs_add, is_pe, meta, syms)
    fns["neg_rodata_write"] = _add_fn(a, "neg_rodata_write", _neg_rodata_write, is_pe, meta, syms)
    return fns, "fn_test_mem_imm"


# ---------------------------------------------------------------------------
# G2: Shifts & Rotates (widths, count masking, 0-count, undefined flag stops)
# ---------------------------------------------------------------------------

def g2_builder(a: Asm, is_pe: bool, _ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    mov_eax_arg1 = b"\x89\xc8" if is_pe else b"\x89\xf8"
    mov_rax_arg1 = b"\x48\x89\xc8" if is_pe else b"\x48\x89\xf8"
    mov_ecx_arg2 = b"\x89\xd1" if is_pe else b"\x89\xf1"

    def _shr32_by_1() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        sp = a.emit(b"\xd1\xe8")  # shr eax, 1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _shl64_by_1() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        sp = a.emit(b"\x48\xd1\xe0")  # shl rax, 1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _sar64_by_cl() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        a.emit(mov_ecx_arg2)
        sp = a.emit(b"\x48\xd3\xf8")  # sar rax, cl
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _shr32_by_cl() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        a.emit(mov_ecx_arg2)
        sp = a.emit(b"\xd3\xe8")  # shr eax, cl
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _ror64_imm() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        sp = a.emit(b"\x48\xc1\xc8\x0d")  # ror rax, 13
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _rol32_imm() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        sp = a.emit(b"\xc1\xc0\x05")  # rol eax, 5
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _shift_zero_count() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        sp1 = a.emit(b"\x48\xc1\xe0\x00")  # shl rax, 0
        sp2 = a.emit(b"\x48\xc1\xf8\x00")  # sar rax, 0
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _neg_shr_gt1_jo() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        a.emit(b"\xc1\xe8\x02")  # shr eax, 2 (OF undefined!)
        sp = a.jo("g2_jo_t")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        a.label("g2_jo_t")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "undef_of_after_shr_gt1", "negative_spans": [sp]}

    def _neg_rol_je() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        a.emit(b"\x48\xc1\xc0\x03")  # rol rax, 3 (ZF undefined!)
        sp = a.je("g2_rol_t")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        a.label("g2_rol_t")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "undef_zf_after_rol", "negative_spans": [sp]}

    def _neg_ror_js() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        a.emit(b"\x48\xc1\xc8\x05")  # ror rax, 5 (SF undefined!)
        sp = a.js("g2_ror_t")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        a.label("g2_ror_t")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "undef_sf_after_ror", "negative_spans": [sp]}

    fns["fn_shr32_by_1"] = _add_fn(a, "fn_shr32_by_1", _shr32_by_1, is_pe, meta, syms)
    fns["fn_shl64_by_1"] = _add_fn(a, "fn_shl64_by_1", _shl64_by_1, is_pe, meta, syms)
    fns["fn_sar64_by_cl"] = _add_fn(a, "fn_sar64_by_cl", _sar64_by_cl, is_pe, meta, syms)
    fns["fn_shr32_by_cl"] = _add_fn(a, "fn_shr32_by_cl", _shr32_by_cl, is_pe, meta, syms)
    fns["fn_ror64_imm"] = _add_fn(a, "fn_ror64_imm", _ror64_imm, is_pe, meta, syms)
    fns["fn_rol32_imm"] = _add_fn(a, "fn_rol32_imm", _rol32_imm, is_pe, meta, syms)
    fns["fn_shift_zero_count"] = _add_fn(a, "fn_shift_zero_count", _shift_zero_count, is_pe, meta, syms)
    fns["neg_shr_gt1_jo"] = _add_fn(a, "neg_shr_gt1_jo", _neg_shr_gt1_jo, is_pe, meta, syms)
    fns["neg_rol_je"] = _add_fn(a, "neg_rol_je", _neg_rol_je, is_pe, meta, syms)
    fns["neg_ror_js"] = _add_fn(a, "neg_ror_js", _neg_ror_js, is_pe, meta, syms)
    return fns, "fn_shr32_by_1"


# ---------------------------------------------------------------------------
# G3: KnownBits machine widths, partial-reg preservation & wrapping add
# ---------------------------------------------------------------------------

def g3_builder(a: Asm, is_pe: bool, _ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    mov_eax_arg1 = b"\x89\xc8" if is_pe else b"\x89\xf8"
    mov_rax_arg1 = b"\x48\x89\xc8" if is_pe else b"\x48\x89\xf8"
    mov_rdx_arg2 = b"\x48\x89\xd2" if is_pe else b"\x48\x89\xf2"
    # mov al, dl / sil (Win64: 88 d0; SysV: 40 88 f0)
    mov_al_arg2 = b"\x88\xd0" if is_pe else b"\x40\x88\xf0"
    # mov ax, dx / si
    mov_ax_arg2 = b"\x66\x89\xd0" if is_pe else b"\x66\x89\xf0"

    def _redundant_mask32() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        a.emit(b"\xb9\xff\xff\xff\xff")  # mov ecx, 0xffffffff (zero-ext to 0x00000000ffffffff)
        sp = a.emit(b"\x48\x21\xc8")      # and rax, rcx
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _knownbits_and_or() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        sp1 = a.emit(b"\x25\xff\x00\xff\x00")  # and eax, 0x00ff00ff
        sp2 = a.emit(b"\x0d\x00\x01\x00\x00")  # or eax, 0x00000100
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _wrapping_add32() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        sp = a.emit(b"\x83\xc0\x01")  # add eax, 1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _narrow_write_al() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        sp = a.emit(mov_al_arg2)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _narrow_write_ax() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        sp = a.emit(mov_ax_arg2)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _narrow_write_ah() -> dict[str, Any]:
        a.emit(mov_rax_arg1)
        if not is_pe:
            a.emit(mov_rdx_arg2)  # move rsi -> rdx so we can use dl without REX
        sp = a.emit(b"\x88\xd4")  # mov ah, dl (no REX prefix!)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _or_100_movzx_al() -> dict[str, Any]:
        a.emit(mov_eax_arg1)
        sp1 = a.emit(b"\x0d\x00\x01\x00\x00")  # or eax, 0x100
        sp2 = a.emit(b"\x0f\xb6\xc0")          # movzx eax, al (must keep & 0xff!)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    fns["fn_redundant_mask32"] = _add_fn(a, "fn_redundant_mask32", _redundant_mask32, is_pe, meta, syms)
    fns["fn_knownbits_and_or"] = _add_fn(a, "fn_knownbits_and_or", _knownbits_and_or, is_pe, meta, syms)
    fns["fn_wrapping_add32"] = _add_fn(a, "fn_wrapping_add32", _wrapping_add32, is_pe, meta, syms)
    fns["fn_narrow_write_al"] = _add_fn(a, "fn_narrow_write_al", _narrow_write_al, is_pe, meta, syms)
    fns["fn_narrow_write_ax"] = _add_fn(a, "fn_narrow_write_ax", _narrow_write_ax, is_pe, meta, syms)
    fns["fn_narrow_write_ah"] = _add_fn(a, "fn_narrow_write_ah", _narrow_write_ah, is_pe, meta, syms)
    fns["fn_or_100_movzx_al"] = _add_fn(a, "fn_or_100_movzx_al", _or_100_movzx_al, is_pe, meta, syms)
    return fns, "fn_redundant_mask32"


# ---------------------------------------------------------------------------
# G4: Unified SIMD/SSE Scalar Movement, Zeroing, Comparisons & Conversions
# ---------------------------------------------------------------------------

def g4_rodata() -> bytes:
    # 0x00: 1.5, 0x08: -0.0, 0x10: 2.0, 0x18: 0.0
    return struct.pack("<ddQd", 1.5, -0.0, 0x4000000000000000, 0.0) + (b"\x00" * 32)


def g4_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    rm_b = 1 if is_pe else 7
    const_1_5 = ro_va + 0x00
    const_2_0 = ro_va + 0x10

    def _movsd_load_mem() -> dict[str, Any]:
        sp = a.emit(bytes([0xF2, 0x0F, 0x10, rm_b]))  # movsd xmm0, [arg1]
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _movsd_load_rodata() -> dict[str, Any]:
        sp = a.rip_insn(b"\xf2\x0f\x10\x05", const_1_5)  # movsd xmm0, [rip+1.5]
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _movsd_reg_reg() -> dict[str, Any]:
        sp = a.emit(b"\xf2\x0f\x10\xc1")  # movsd xmm0, xmm1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _movsd_store_mem() -> dict[str, Any]:
        # SysV: movsd [rdi], xmm0; Win64: movsd [rcx], xmm1
        reg_mod = 0x08 if is_pe else 0x00
        sp = a.emit(bytes([0xF2, 0x0F, 0x11, reg_mod | rm_b]))
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _pxor_movups_zero16() -> dict[str, Any]:
        sp1 = a.emit(b"\x66\x0f\xef\xc0")              # pxor xmm0, xmm0
        sp2 = a.emit(bytes([0x0F, 0x11, rm_b]))        # movups [arg1], xmm0
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _sse_arith_const() -> dict[str, Any]:
        sp1 = a.emit(bytes([0xF2, 0x0F, 0x10, rm_b]))               # movsd xmm0, [arg1]
        sp2 = a.rip_insn(b"\xf2\x0f\x58\x05", const_2_0)            # addsd xmm0, [rip+2.0]
        sp3 = a.emit(bytes([0xF2, 0x0F, 0x5C, 0x40 | rm_b, 0x08]))  # subsd xmm0, [arg1+8]
        sp4 = a.rip_insn(b"\xf2\x0f\x59\x05", const_1_5)            # mulsd xmm0, [rip+1.5]
        sp5 = a.rip_insn(b"\xf2\x0f\x5e\x05", const_2_0)            # divsd xmm0, [rip+2.0]
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2, sp3, sp4, sp5]}

    def _sse_cvt() -> dict[str, Any]:
        sp1 = a.emit(bytes([0xF2, 0x0F, 0x2A, 0xC0 | rm_b]))  # cvtsi2sd xmm0, arg1_32
        sp2 = a.rip_insn(b"\xf2\x0f\x58\x05", const_1_5)      # addsd xmm0, [rip+1.5]
        sp3 = a.emit(b"\xf2\x48\x0f\x2c\xc0")                 # cvttsd2si rax, xmm0
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2, sp3]}

    def _comisd_branch() -> dict[str, Any]:
        sp = a.rip_insn(b"\x66\x0f\x2f\x05", const_1_5)  # comisd xmm0, [rip+1.5]
        a.ja("g4_comisd_hi")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        a.label("g4_comisd_hi")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _ucomisd_reg() -> dict[str, Any]:
        sp = a.emit(b"\x66\x0f\x2e\xc1")  # ucomisd xmm0, xmm1
        a.emit(b"\x0f\x94\xc0")           # sete al
        a.emit(b"\x0f\xb6\xc0")           # movzx eax, al
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _neg_vmovsd() -> dict[str, Any]:
        sp = a.emit(bytes([0xC5, 0xFB, 0x10, rm_b]))  # vmovsd xmm0, [arg1]
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "vex_vmovsd", "negative_spans": [sp]}

    def _neg_movups_nonzero() -> dict[str, Any]:
        sp = a.emit(bytes([0x0F, 0x11, rm_b]))  # movups [arg1], xmm0 (non-zero!)
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "movups_unknown_xmm", "negative_spans": [sp]}

    def _neg_movsd_rodata_write() -> dict[str, Any]:
        a.rip_insn(b"\x48\x8d\x05", const_2_0)    # lea rax, [rip+const_2_0]
        sp = a.emit(b"\xf2\x0f\x11\x00")          # movsd [rax], xmm0
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "rodata_movsd_write", "negative_spans": [sp]}

    def _neg_movsd_unclosed_rsp() -> dict[str, Any]:
        sp = a.emit(b"\xf2\x0f\x10\x44\x24\x10")  # movsd xmm0, [rsp+0x10] (no sub rsp!)
        a.emit(b"\xf2\x0f\x11\x44\x24\x18")       # movsd [rsp+0x18], xmm0
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "unclosed_rsp_movsd", "negative_spans": [sp]}

    fns["fn_movsd_load_mem"] = _add_fn(a, "fn_movsd_load_mem", _movsd_load_mem, is_pe, meta, syms)
    fns["fn_movsd_load_rodata"] = _add_fn(a, "fn_movsd_load_rodata", _movsd_load_rodata, is_pe, meta, syms)
    fns["fn_movsd_reg_reg"] = _add_fn(a, "fn_movsd_reg_reg", _movsd_reg_reg, is_pe, meta, syms)
    fns["fn_movsd_store_mem"] = _add_fn(a, "fn_movsd_store_mem", _movsd_store_mem, is_pe, meta, syms)
    fns["fn_pxor_movups_zero16"] = _add_fn(a, "fn_pxor_movups_zero16", _pxor_movups_zero16, is_pe, meta, syms)
    fns["fn_sse_arith_const"] = _add_fn(a, "fn_sse_arith_const", _sse_arith_const, is_pe, meta, syms)
    fns["fn_sse_cvt"] = _add_fn(a, "fn_sse_cvt", _sse_cvt, is_pe, meta, syms)
    fns["fn_comisd_branch"] = _add_fn(a, "fn_comisd_branch", _comisd_branch, is_pe, meta, syms)
    fns["fn_ucomisd_reg"] = _add_fn(a, "fn_ucomisd_reg", _ucomisd_reg, is_pe, meta, syms)
    fns["neg_vmovsd"] = _add_fn(a, "neg_vmovsd", _neg_vmovsd, is_pe, meta, syms)
    fns["neg_movups_nonzero"] = _add_fn(a, "neg_movups_nonzero", _neg_movups_nonzero, is_pe, meta, syms)
    fns["neg_movsd_rodata_write"] = _add_fn(a, "neg_movsd_rodata_write", _neg_movsd_rodata_write, is_pe, meta, syms)
    fns["neg_movsd_unclosed_rsp"] = _add_fn(a, "neg_movsd_unclosed_rsp", _neg_movsd_unclosed_rsp, is_pe, meta, syms)
    return fns, "fn_movsd_load_mem"


# ---------------------------------------------------------------------------
# G5: movsxd 4-byte read width fix & mixed-width / indexed memory operands
# ---------------------------------------------------------------------------

RO_U64_TABLE = [0x1111111122222222, 0x3333333344444444, 0x5555555566666666, 0x7777777788888888]


def g5_table_bytes() -> bytes:
    return struct.pack("<4Q", *RO_U64_TABLE) + (b"\x00" * 32)


def g5_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    rm_b = 1 if is_pe else 7
    sib_idx_b = (2 << 3) | rm_b if is_pe else (6 << 3) | rm_b  # [rcx+rdx*4] / [rdi+rsi*4]

    def _movsxd_pqdownheap_shape() -> dict[str, Any]:
        # movsxd rax, dword ptr [arg1 + arg2*4 + 0x10]
        sp = a.emit(bytes([0x48, 0x63, 0x44, 0x80 | sib_idx_b, 0x10]))
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _movzx_byte_word() -> dict[str, Any]:
        sp1 = a.emit(bytes([0x0F, 0xB6, 0x40 | rm_b, 0x02]))  # movzx eax, byte [arg1+2]
        sp2 = a.emit(bytes([0x0F, 0xB7, 0x48 | rm_b, 0x04]))  # movzx ecx, word [arg1+4]
        a.emit(b"\x01\xc8")                                   # add eax, ecx
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _static_ro_table_load() -> dict[str, Any]:
        if is_pe:
            a.emit(b"\x83\xe2\x03")                                    # and edx, 3
            a.rip_insn(b"\x4c\x8d\x05", ro_va)                         # lea r8, [rip+ro_va]
            sp = a.emit(b"\x49\x8b\x04\xd0")                           # mov rax, [r8 + rdx*8]
        else:
            a.emit(b"\x83\xe6\x03")                                    # and esi, 3
            sp = a.emit(b"\x48\x8b\x04\xf5" + struct.pack("<I", ro_va)) # mov rax, [rsi*8 + ro_va]
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _imul_and_lea_scale() -> dict[str, Any]:
        # lea rax, [arg2*8 + 0x10]
        sib_s8 = (2 << 3) | 5 if is_pe else (6 << 3) | 5
        sp_lea = a.emit(bytes([0x48, 0x8D, 0x04, 0xC0 | sib_s8]) + struct.pack("<i", 0x10))
        sp_imul = a.emit(bytes([0x48, 0x0F, 0xAF, 0xC0 | rm_b]))  # imul rax, arg1
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp_lea, sp_imul]}

    def _neg_rw_data_table_load() -> dict[str, Any]:
        if is_pe:
            a.emit(b"\x83\xe2\x03")
            a.rip_insn(b"\x4c\x8d\x05", rw_va)                         # lea r8, [rip+rw_va]
            sp = a.emit(b"\x49\x8b\x04\xd0")                           # mov rax, [r8 + rdx*8]
        else:
            a.emit(b"\x83\xe6\x03")
            sp = a.emit(b"\x48\x8b\x04\xf5" + struct.pack("<I", rw_va)) # mov rax, [rsi*8 + rw_va]
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "rw_data_table_load", "negative_spans": [sp]}

    def _neg_overlapping_alias() -> dict[str, Any]:
        reg_arg2 = 0x10 if is_pe else 0x30  # rdx / rsi in ModRM reg field
        a.emit(bytes([0x48, 0x89, reg_arg2 | rm_b]))          # mov [arg1], arg2
        sp = a.emit(bytes([0x0F, 0xB6, 0x40 | rm_b, 0x03]))   # movzx eax, byte [arg1+3]
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "partial_overlapping_alias", "negative_spans": [sp]}

    fns["fn_movsxd_pqdownheap_shape"] = _add_fn(a, "fn_movsxd_pqdownheap_shape", _movsxd_pqdownheap_shape, is_pe, meta, syms)
    fns["fn_movzx_byte_word"] = _add_fn(a, "fn_movzx_byte_word", _movzx_byte_word, is_pe, meta, syms)
    fns["fn_static_ro_table_load"] = _add_fn(a, "fn_static_ro_table_load", _static_ro_table_load, is_pe, meta, syms)
    fns["fn_imul_and_lea_scale"] = _add_fn(a, "fn_imul_and_lea_scale", _imul_and_lea_scale, is_pe, meta, syms)
    fns["neg_rw_data_table_load"] = _add_fn(a, "neg_rw_data_table_load", _neg_rw_data_table_load, is_pe, meta, syms)
    fns["neg_overlapping_alias"] = _add_fn(a, "neg_overlapping_alias", _neg_overlapping_alias, is_pe, meta, syms)
    return fns, "fn_movsxd_pqdownheap_shape"


# ---------------------------------------------------------------------------
# G6: Flag producers & conditional consumers (setcc, cmovcc, narrow cmp, test ah)
# ---------------------------------------------------------------------------

def g6_builder(a: Asm, is_pe: bool, _ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    rm_b = 1 if is_pe else 7
    cmp_a1_a2 = b"\x39\xd1" if is_pe else b"\x39\xf7"        # cmp ecx, edx / cmp edi, esi
    mov_rax_a1 = b"\x48\x89\xc8" if is_pe else b"\x48\x89\xf8"
    mov_eax_a1 = b"\x89\xc8" if is_pe else b"\x89\xf8"
    test_a2 = b"\x85\xd2" if is_pe else b"\x85\xf6"          # test edx, edx / test esi, esi
    cmovne_eax_a3 = b"\x41\x0f\x45\xc0" if is_pe else b"\x0f\x45\xc2"  # cmovne eax, r8d / edx
    cmovns_rax_a3 = b"\x49\x0f\x49\xc0" if is_pe else b"\x48\x0f\x49\xc2"  # cmovns rax, r8 / rdx
    cmp_a2_a3 = b"\x44\x39\xc2" if is_pe else b"\x39\xd6"    # cmp edx, r8d / cmp esi, edx
    cmova_rax_a2 = b"\x48\x0f\x47\xc2" if is_pe else b"\x48\x0f\x47\xc6"   # cmova rax, rdx / rsi
    cmove_rax_a3 = b"\x49\x0f\x44\xc0" if is_pe else b"\x48\x0f\x44\xc2"   # cmove rax, r8 / rdx
    cmovs_rax_a3 = b"\x49\x0f\x48\xc0" if is_pe else b"\x48\x0f\x48\xc2"   # cmovs rax, r8 / rdx

    def _make_setcc(op3: bytes) -> Any:
        def _fn() -> dict[str, Any]:
            a.emit(cmp_a1_a2)
            sp = a.emit(op3)            # setcc al
            a.emit(b"\x0f\xb6\xc0")     # movzx eax, al
            a.emit(b"\xc3")
            return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}
        return _fn

    def _cmovne32_zext() -> dict[str, Any]:
        a.emit(mov_rax_a1)
        a.emit(test_a2)
        sp = a.emit(cmovne_eax_a3)      # 32-bit cmovne MUST zero-ext upper 32 even when false!
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _cmovns_cmove() -> dict[str, Any]:
        a.emit(mov_rax_a1)
        a.emit(test_a2)
        sp1 = a.emit(cmovns_rax_a3)
        sp2 = a.emit(cmove_rax_a3)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _cmova_cmovs() -> dict[str, Any]:
        a.emit(mov_rax_a1)
        a.emit(cmp_a2_a3)
        sp1 = a.emit(cmova_rax_a2)
        sp2 = a.emit(cmovs_rax_a3)
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _narrow_cmp_mem() -> dict[str, Any]:
        # cmp arg2_8, byte [arg1+4] (Win64: 3a 51 04; SysV: 40 3a 77 04)
        sp1 = a.emit(b"\x3a\x51\x04" if is_pe else b"\x40\x3a\x77\x04")
        a.emit(b"\x0f\x94\xc0")      # sete al
        a.emit(b"\x44\x0f\xb6\xc0")  # movzx r8d, al (volatile on SysV & Win64; preserves arg1/arg2)
        # cmp byte [arg1+5], arg2_8 (Win64: 38 51 05; SysV: 40 38 77 05)
        sp2 = a.emit(b"\x38\x51\x05" if is_pe else b"\x40\x38\x77\x05")
        a.emit(b"\x0f\x95\xc0")      # setne al
        a.emit(b"\x0f\xb6\xc0")      # movzx eax, al
        a.emit(b"\x44\x09\xc0")      # or eax, r8d
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp1, sp2]}

    def _test_ah_imm() -> dict[str, Any]:
        a.emit(mov_eax_a1)
        sp = a.emit(b"\xf6\xc4\x08")  # test ah, 0x08
        a.emit(b"\x0f\x95\xc0")       # setne al
        a.emit(b"\x0f\xb6\xc0")       # movzx eax, al
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp]}

    def _neg_cmov_after_opaque() -> dict[str, Any]:
        a.emit(b"\x0f\xa2")  # cpuid
        sp = a.emit(bytes([0x48, 0x0F, 0x45, 0xC0 | rm_b]))  # cmovne rax, arg1
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "cmov_unknown_flags", "negative_spans": [sp]}

    def _neg_setcc_after_opaque() -> dict[str, Any]:
        a.emit(b"\x0f\xa2")
        sp = a.emit(b"\x0f\x95\xc0")  # setne al
        a.emit(b"\x0f\xb6\xc0")
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "setcc_unknown_flags", "negative_spans": [sp]}

    def _neg_jcc_unknown_flags() -> dict[str, Any]:
        a.emit(b"\x0f\xa2")
        sp = a.je("g6_uf_z")
        a.emit(b"\xb8\x01\x00\x00\x00")
        a.emit(b"\xc3")
        a.label("g6_uf_z")
        a.emit(b"\x31\xc0")
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "jcc_unknown_flags", "negative_spans": [sp]}

    fns["fn_sete"] = _add_fn(a, "fn_sete", _make_setcc(b"\x0f\x94\xc0"), is_pe, meta, syms)
    fns["fn_setne"] = _add_fn(a, "fn_setne", _make_setcc(b"\x0f\x95\xc0"), is_pe, meta, syms)
    fns["fn_setg"] = _add_fn(a, "fn_setg", _make_setcc(b"\x0f\x9f\xc0"), is_pe, meta, syms)
    fns["fn_seta"] = _add_fn(a, "fn_seta", _make_setcc(b"\x0f\x97\xc0"), is_pe, meta, syms)
    fns["fn_setbe"] = _add_fn(a, "fn_setbe", _make_setcc(b"\x0f\x96\xc0"), is_pe, meta, syms)
    fns["fn_cmovne32_zext"] = _add_fn(a, "fn_cmovne32_zext", _cmovne32_zext, is_pe, meta, syms)
    fns["fn_cmovns_cmove"] = _add_fn(a, "fn_cmovns_cmove", _cmovns_cmove, is_pe, meta, syms)
    fns["fn_cmova_cmovs"] = _add_fn(a, "fn_cmova_cmovs", _cmova_cmovs, is_pe, meta, syms)
    fns["fn_narrow_cmp_mem"] = _add_fn(a, "fn_narrow_cmp_mem", _narrow_cmp_mem, is_pe, meta, syms)
    fns["fn_test_ah_imm"] = _add_fn(a, "fn_test_ah_imm", _test_ah_imm, is_pe, meta, syms)
    fns["neg_cmov_after_opaque"] = _add_fn(a, "neg_cmov_after_opaque", _neg_cmov_after_opaque, is_pe, meta, syms)
    fns["neg_setcc_after_opaque"] = _add_fn(a, "neg_setcc_after_opaque", _neg_setcc_after_opaque, is_pe, meta, syms)
    fns["neg_jcc_unknown_flags"] = _add_fn(a, "neg_jcc_unknown_flags", _neg_jcc_unknown_flags, is_pe, meta, syms)
    return fns, "fn_sete"


# ---------------------------------------------------------------------------
# G7: NOP idioms & strict context-stop preservation
# ---------------------------------------------------------------------------

def g7_builder(a: Asm, is_pe: bool, ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    fns: dict[str, Any] = {}
    rm_b = 1 if is_pe else 7
    mov_eax_a1 = b"\x89\xc8" if is_pe else b"\x89\xf8"
    mov_rbp_a1 = b"\x48\x89\xcd" if is_pe else b"\x48\x89\xfd"
    frame_sz = 0x28 if is_pe else 0x08

    def _nop_idioms() -> dict[str, Any]:
        a.emit(bytes([0x48, 0x83, 0xEC, frame_sz]))  # sub rsp, frame_sz
        sp_nop4 = a.emit(b"\x0f\x1f\x40\x00")        # nop dword [rax+0]
        sp_xchg = a.emit(b"\x66\x90")                # xchg ax, ax
        a.emit(mov_eax_a1)
        a.emit(b"\x83\xc0\x07")                      # add eax, 7
        a.emit(bytes([0x48, 0x83, 0xC4, frame_sz]))  # add rsp, frame_sz
        a.emit(b"\xc3")
        return {"kind": "positive", "expected_flow": "Ready", "key_spans": [sp_nop4, sp_xchg]}

    def _neg_unclosed_rsp_no_leak() -> dict[str, Any]:
        sp_stop = a.emit(b"\x48\x8b\x44\x24\x18")    # mov rax, [rsp+0x18] (unclosed!)
        sp_after1 = a.emit(b"\x83\xc0\x01")          # add eax, 1 (must NOT leak into Trace!)
        sp_after2 = a.emit(b"\x83\xf0\x05")          # xor eax, 5 (must NOT leak into Trace!)
        a.emit(b"\xc3")
        return {
            "kind": "negative",
            "negative_reason": "unclosed_rsp_stop_no_leak",
            "negative_spans": [sp_stop, sp_after1, sp_after2],
        }

    def _neg_rbp_non_fp_reuse() -> dict[str, Any]:
        a.emit(b"\x55")                              # push rbp
        a.emit(mov_rbp_a1)                           # mov rbp, arg1 (NOT mov rbp, rsp!)
        sp = a.emit(b"\x48\x8b\x45\x08")             # mov rax, [rbp+0x8]
        a.emit(b"\x5d")                              # pop rbp
        a.emit(b"\xc3")
        return {"kind": "negative", "negative_reason": "non_fp_rbp_reuse", "negative_spans": [sp]}

    def _neg_unverified_call_barrier() -> dict[str, Any]:
        a.emit(bytes([0x48, 0x83, 0xEC, frame_sz]))
        a.emit(b"\x66\x0f\xef\xc0")                  # pxor xmm0, xmm0
        a.emit(b"\xb8\x00\x01\x00\x00")              # mov eax, 0x100
        if is_pe:
            sp_call = a.call_iat(ext["TESTDLL.dll!ext_barrier"])
        else:
            sp_call = a.call(ext["ext_barrier"])
        sp_movups = a.emit(bytes([0x0F, 0x11, rm_b]))  # movups [arg1], xmm0 (AFTER call!)
        a.emit(b"\x0f\xb6\xc0")                        # movzx eax, al (AFTER call!)
        a.emit(bytes([0x48, 0x83, 0xC4, frame_sz]))
        a.emit(b"\xc3")
        return {
            "kind": "negative",
            "negative_reason": "unverified_call_barrier",
            "negative_spans": [sp_call, sp_movups],
        }

    fns["fn_nop_idioms"] = _add_fn(a, "fn_nop_idioms", _nop_idioms, is_pe, meta, syms)
    fns["neg_unclosed_rsp_no_leak"] = _add_fn(a, "neg_unclosed_rsp_no_leak", _neg_unclosed_rsp_no_leak, is_pe, meta, syms)
    fns["neg_rbp_non_fp_reuse"] = _add_fn(a, "neg_rbp_non_fp_reuse", _neg_rbp_non_fp_reuse, is_pe, meta, syms)
    fns["neg_unverified_call_barrier"] = _add_fn(a, "neg_unverified_call_barrier", _neg_unverified_call_barrier, is_pe, meta, syms)
    return fns, "fn_nop_idioms"


def generate_all(out_dir: Path, reference_path: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    specs = [
        ("g1_int_mem_alu", g1_builder, {}),
        ("g2_shifts_rotates", g2_builder, {}),
        ("g3_knownbits_width", g3_builder, {}),
        ("g4_sse_scalar", g4_builder, {"rodata": g4_rodata()}),
        ("g5_movsxd_mixed_mem", g5_builder, {"rodata": g5_table_bytes(), "data": g5_table_bytes()}),
        ("g6_flags_cmov_setcc", g6_builder, {}),
        (
            "g7_nop_stack_stops",
            g7_builder,
            {"plt_names": ["ext_barrier"], "imports": [("TESTDLL.dll", ["ext_barrier"])]},
        ),
    ]

    fixtures_meta: dict[str, Any] = {}
    for stem, builder, kwargs in specs:
        (elf_bytes, elf_meta), (pe_bytes, pe_meta) = _build_pair(builder, **kwargs)
        for ext, raw, meta in ((".elf", elf_bytes, elf_meta), (".pe", pe_bytes, pe_meta)):
            fname = f"{stem}{ext}"
            fpath = out_dir / fname
            fpath.write_bytes(raw)
            meta["file"] = fname
            meta["sha256"] = sha256_bytes(raw)
            meta["size"] = len(raw)
            fixtures_meta[fname] = meta

    reference: dict[str, Any] = {
        "schema": "revium.r41817.reference/1",
        "expected_min_analysis_version": EXPECTED_MIN_ANALYSIS_VERSION,
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "fixtures": fixtures_meta,
        "full_corpus": {
            "lua_path": "target/r410/lua",
            "minigzip_path": "target/r410/minigzip",
            "scope_tsv": "evaluation/reviews/r41811-function-scope.tsv",
            "baseline_ready_count": 421,
            "baseline_total_functions": 822,
            "baseline_ready_tc_lo": 141,
            "baseline_total_tc_lo": 632,
            "max_ready_tc_lo": 25,
            "max_total_tc_lo": 120,
            "pqdownheap_va": "0x40dcf0",
            "pqdownheap_movsxd_vas": ["0x40dd23", "0x40dd40"],
        },
        "truth_vectors": {
            "g1_test_mem_imm": [
                {"byte_val": 0x04, "expected": 1},
                {"byte_val": 0x00, "expected": 0},
                {"byte_val": 0x05, "expected": 1},
                {"byte_val": 0xFB, "expected": 0},
            ],
            "g2_sar64_counts": [0, 1, 4, 63, 64, 65],
            "g2_shr32_counts": [0, 1, 31, 32, 33],
            "g3_high_bit_canary": "0x1122334455667788",
            "g3_wrapping_add32": [
                {"x": 0x7FFFFFFF, "expected": 0x80000000},
                {"x": 0xFFFFFFFF, "expected": 0x00000000},
                {"x": 0, "expected": 1},
            ],
            "g4_ieee_bits": {
                "pos_zero": "0x0000000000000000",
                "neg_zero": "0x8000000000000000",
                "qnan": "0x7ff8000000000000",
                "subnormal": "0x0000000000000001",
                "one_point_five": "0x3ff8000000000000",
            },
            "g5_ro_u64_table": [hex(x) for x in RO_U64_TABLE],
            "g5_movsxd_guard_bytes": "0xdeadbeef",
        },
    }

    reference_path.parent.mkdir(parents=True, exist_ok=True)
    reference_path.write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(fixtures_meta)} fixtures in {out_dir}")
    print(f"Wrote reference to {reference_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.17 blind control fixtures.")
    parser.add_argument("--out", "--fixtures-dir", dest="out_dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()
    generate_all(args.out_dir, args.reference)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
