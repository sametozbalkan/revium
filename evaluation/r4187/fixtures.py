#!/usr/bin/env python3
"""Deterministic generator for R4.18.7 control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r4187-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4187/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. loop_verified_calls_and_joins       — ELF64 & PE32+ leaf calls in loops, multi-call & zero-trip bypass joins
  2. loop_abi_calls_and_callee_saves     — ELF64 PLT & PE32+ IAT calls inside loops with callee-saved accumulators
  3. loop_call_clobber_and_alias_negatives — SysV volatile rcx, Win64 xmm5, stack drift, escaping alias (all Partial)
  4. ro_jump_table_switch_elf_and_pe     — ELF64 PIC rel32, PE32+ RVA32, ELF64 abs64 RO jump tables
  5. indirect_transfer_negatives         — writable .data JT, unbounded JT, signed JT, bad target, call rax/[rdi+8]
  6. larger_regions_beyond_128_blocks    — ELF64 & PE32+ ~178-block functions above old (128, 512) cap
  7. region_budget_and_cancellation      — >512-block fail-closed, 10-block --max-blocks 4 isolation, --max-lines 8
  8. partial_pseudocode_source_linked    — cpuid, call rax, writable JT, >512-block region_budget barriers & spans
  9. separate_partial_vs_ready_scoring   — mixed ELF64 (2 Ready + 2 Partial) verifying disjoint metrics
  10. cache_version_17_and_mcp_parity    — SQLite v5 version 17, stale 16 miss, live stdio MCP Ready & Partial parity
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4187-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4187/reference.json")

EXPECTED_ANALYSIS_VERSION = 17
EXPECTED_SCHEMA_VERSION = 5
STALE_ANALYSIS_VERSION = 16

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
STB_LOCAL = 0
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


def cet_plt_thunk(thunk_va: int, slot_va: int) -> bytes:
    """CET .plt.sec thunk: endbr64; jmp [rip+disp32]; nop4."""
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


def build_eh_frame_blob(meta_va: int, fdes: list[tuple[int, int]]) -> tuple[bytes, int]:
    """Build valid PT_GNU_EH_FRAME header + CIE + FDEs at `meta_va`."""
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
    """Tiny deterministic x86-64 emitter with PC-relative & RIP-relative fixups."""

    def __init__(self, base_va: int) -> None:
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str | int, int, int]] = []

    def va(self) -> int:
        return self.base_va + len(self.buf)

    def label(self, name: str) -> int:
        if name in self.labels:
            raise ValueError(f"duplicate label: {name}")
        self.labels[name] = self.va()
        return self.labels[name]

    def emit(self, data: bytes) -> int:
        addr = self.va()
        self.buf.extend(data)
        return addr

    def align(self, boundary: int, fill: bytes = b"\x90") -> None:
        rem = len(self.buf) % boundary
        if rem:
            self.buf.extend(fill * (boundary - rem))

    def _rel(self, opcode: bytes, target: str | int, width: int = 4) -> int:
        addr = self.va()
        self.buf.extend(opcode)
        patch = len(self.buf)
        self.buf.extend(b"\x00" * width)
        self.fixups.append((patch, target, width, self.va()))
        return addr

    def call_rel32(self, target: str | int) -> int:
        return self._rel(b"\xe8", target, 4)

    def call_rip_mem(self, slot_va: int) -> int:
        return self._rel(b"\xff\x15", slot_va, 4)

    def jmp_short(self, target: str | int) -> int:
        return self._rel(b"\xeb", target, 1)

    def jmp_rel32(self, target: str | int) -> int:
        return self._rel(b"\xe9", target, 4)

    def jcc_short(self, cc: str, target: str | int) -> int:
        ops = {
            "e": b"\x74", "ne": b"\x75",
            "b": b"\x72", "ae": b"\x73",
            "be": b"\x76", "a": b"\x77",
            "s": b"\x78", "ns": b"\x79",
            "p": b"\x7a", "np": b"\x7b",
            "l": b"\x7c", "g": b"\x7f",
        }
        return self._rel(ops[cc], target, 1)

    def jcc_rel32(self, cc: str, target: str | int) -> int:
        ops = {
            "e": b"\x0f\x84", "ne": b"\x0f\x85",
            "b": b"\x0f\x82", "ae": b"\x0f\x83",
            "be": b"\x0f\x86", "a": b"\x0f\x87",
            "s": b"\x0f\x88", "ns": b"\x0f\x89",
            "l": b"\x0f\x8c", "g": b"\x0f\x8f",
        }
        return self._rel(ops[cc], target, 4)

    def lea_rdx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x15", target_va, 4)

    def lea_r8_rip(self, target_va: int) -> int:
        return self._rel(b"\x4c\x8d\x05", target_va, 4)

    def mov_eax_imm(self, imm: int) -> int:
        return self.emit(b"\xb8" + struct.pack("<I", imm & 0xFFFF_FFFF))

    def finalize(self) -> bytes:
        for patch, target, width, next_va in self.fixups:
            target_va = self.labels[target] if isinstance(target, str) else target
            disp = target_va - next_va
            if width == 1:
                if not (-128 <= disp <= 127):
                    raise ValueError(f"rel8 out of range ({disp}) for {target}")
                struct.pack_into("<b", self.buf, patch, disp)
            elif width == 4:
                if not (-(1 << 31) <= disp < (1 << 31)):
                    raise ValueError(f"rel32 out of range ({disp}) for {target}")
                struct.pack_into("<i", self.buf, patch, disp)
            else:
                raise ValueError(f"unsupported width {width}")
        return bytes(self.buf)


def build_elf_image(
    *,
    plt_names: list[str],
    rodata_size: int = 0,
    data_size: int = 0,
    rx_max_pages: int = 1,
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid ELF64 ET_EXEC with multi-page .text, .rodata, .data, PLT/GOT, eh_frame, symtab."""
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
    rx_span = align_up(max(rx_max_pages * 0x1000, 0x1000), 0x1000)
    rw_file, rw_va = rx_file + rx_span, rx_va + rx_span

    plt_stride = 16
    plt_area_size = align_up(max(len(plt_names) * plt_stride, 0x10), 0x100) if plt_names else 0
    plt_sec_va = rx_va
    text_va = rx_va + plt_area_size

    data_va = rw_va
    data_aligned = align_up(data_size, 16) if data_size else 0
    dynamic_va = rw_va + data_aligned
    got_plt_va = dynamic_va + 0x100 if plt_names else dynamic_va

    plt_slots: dict[str, int] = {}
    plt_thunks: dict[str, int] = {}
    plt_sec = bytearray()
    for i, name in enumerate(plt_names):
        slot_va = got_plt_va + 24 + i * 8
        thunk_va = plt_sec_va + i * plt_stride
        plt_slots[name] = slot_va
        plt_thunks[name] = thunk_va
        plt_sec.extend(cet_plt_thunk(thunk_va, slot_va))

    rodata_va = ro_va
    result = code_builder(text_va, plt_thunks, rodata_va, data_va)
    if len(result) == 5:
        code, entry_va, fdes, symbols, meta = result
        rodata_payload = b"\x00" * rodata_size
        data_payload = b"\x00" * data_size
    else:
        code, entry_va, fdes, symbols, meta, rodata_payload, data_payload = result

    if rodata_size and len(rodata_payload) != rodata_size:
        raise ValueError(f"rodata_payload len {len(rodata_payload)} != rodata_size {rodata_size}")
    if data_size and len(data_payload) != data_size:
        raise ValueError(f"data_payload len {len(data_payload)} != data_size {data_size}")

    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text + .plt exceeded {rx_span:#x}: {rx_size:#x}"

    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []
    dyn_entries: list[tuple[int, int]] = []

    if rodata_payload:
        ro_blob.extend(rodata_payload)
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_va, ro_file, len(rodata_payload), 0, 0, 16, 0))
        ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))

    dynstr_sec_idx = 0
    if plt_names:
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

    eh_info: tuple[int, int, int] | None = None
    if with_eh_frame and fdes:
        ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
        eh_off = len(ro_blob)
        eh_va = ro_va + eh_off
        eh_bytes, eh_hdr_len = build_eh_frame_blob(eh_va, fdes)
        ro_blob.extend(eh_bytes)
        eh_info = (ro_file + eh_off, eh_va, eh_hdr_len)
        sections.append((".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, eh_va, ro_file + eh_off, eh_hdr_len, 0, 0, 4, 0))
        cie_off = align_up(eh_hdr_len, 4)
        sections.append((".eh_frame", SHT_PROGBITS, SHF_ALLOC, eh_va + cie_off, ro_file + eh_off + cie_off, len(eh_bytes) - cie_off, 0, 0, 4, 0))

    assert len(ro_blob) <= ro_span, f"RO segment exceeded {ro_span:#x}: {len(ro_blob):#x}"
    if ro_blob:
        blobs.append((ro_file, bytes(ro_blob)))

    if plt_names:
        sections.append((".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16))
        blobs.append((rx_file, bytes(plt_sec)))

    text_sec_idx = len(sections) + 1
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + plt_area_size, len(code), 0, 0, 16, 0))
    blobs.append((rx_file + plt_area_size, code))

    rw_buf = bytearray()
    dynamic_bytes = b""
    if data_payload:
        rw_buf.extend(data_payload)
        sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file, len(data_payload), 0, 0, 16, 0))
        rw_buf.extend(b"\x00" * (data_aligned - len(rw_buf)))

    if plt_names:
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        got_size = 8 * (3 + len(plt_names))
        needed_rw = (got_plt_va - rw_va) + got_size
        if len(rw_buf) < needed_rw:
            rw_buf.extend(b"\x00" * (needed_rw - len(rw_buf)))
        dyn_off = dynamic_va - rw_va
        rw_buf[dyn_off : dyn_off + len(dynamic_bytes)] = dynamic_bytes
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file + dyn_off, len(dynamic_bytes), dynstr_sec_idx, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))

    rw_blob = bytes(rw_buf)
    if rw_blob:
        blobs.append((rw_file, rw_blob))

    cur_file = align_up((rw_file + len(rw_blob)) if rw_blob else (rx_file + rx_size), 16)

    if with_symtab and symbols:
        locals_list = [s for s in symbols if s[3] == STB_LOCAL]
        globals_list = [s for s in symbols if s[3] != STB_LOCAL]
        ordered = locals_list + globals_list
        strtab, str_off = pack_strtab([s[0] for s in ordered])
        symtab = bytearray(24)
        for name, va, size, bind in ordered:
            symtab.extend(struct.pack("<IBBHQQ", str_off[name], (bind << 4) | STT_FUNC, 0, text_sec_idx, va, size))
        sym_file = cur_file
        str_file = sym_file + align_up(len(symtab), 16)
        str_idx = len(sections) + 2
        sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(symtab), str_idx, 1 + len(locals_list), 8, 24))
        sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(strtab), 0, 0, 1, 0))
        blobs.append((sym_file, bytes(symtab)))
        blobs.append((str_file, strtab))
        cur_file = align_up(str_file + len(strtab), 16)

    shstr_names = [s[0] for s in sections] + [".shstrtab"]
    shstr, sh_map = pack_strtab(shstr_names)
    shstr_file = cur_file
    shstr_idx = len(sections) + 1
    blobs.append((shstr_file, shstr))
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))

    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64

    phdrs: list[tuple[int, int, int, int, int, int, int]] = []
    if ro_blob:
        phdrs.append((PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob), 0x1000))
    phdrs.append((PT_LOAD, PF_R | PF_X, rx_file, rx_va, rx_size, rx_size, 0x1000))
    if rw_blob:
        phdrs.append((PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_blob), len(rw_blob), 0x1000))
    if plt_names:
        phdrs.append((PT_DYNAMIC, PF_R | PF_W, rw_file + (dynamic_va - rw_va), dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8))
    if eh_info is not None:
        eh_file_off, eh_va, eh_hdr_len = eh_info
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

    return bytes(buf), {"plt_thunks": plt_thunks, "plt_slots": plt_slots, "rodata_va": rodata_va, "data_va": data_va, "entry_va": entry_va, "meta": meta}


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]],
    text_max_pages: int = 1,
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid PE32+ AMD64 binary supporting multi-page .text, .rdata tables, IAT, and .pdata."""
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + align_up(max(text_max_pages * 0x1000, 0x1000), 0x1000)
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

    res = code_builder(text_va, iat_slots, rdata_va, rdata_rva)
    if len(res) == 4:
        code, entry_va, pdata_vas, meta = res
        rdata_prefix = b""
    else:
        code, entry_va, pdata_vas, meta, rdata_prefix = res

    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded reserved pages"

    rdata = bytearray()
    if rdata_prefix:
        rdata.extend(rdata_prefix)
    directories: dict[int, tuple[int, int]] = {}

    if with_pdata and pdata_vas:
        sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
        rdata.extend(b"\x00" * (align_up(len(rdata), 4) - len(rdata)))
        unwind_rva = rdata_rva + len(rdata)
        rdata.extend(b"\x01\x00\x00\x00")
        pdata_off = align_up(len(rdata), 4)
        rdata.extend(b"\x00" * (pdata_off - len(rdata)))
        pdata_rva = rdata_rva + pdata_off
        for begin_va, end_va in sorted_pdata:
            rdata.extend(struct.pack("<III", begin_va - PE_IMAGE_BASE, end_va - PE_IMAGE_BASE, unwind_rva))
        directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (pdata_rva, len(sorted_pdata) * 12)

    data_sec = bytearray(cur_iat_off) if cur_iat_off else bytearray()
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
        directories[IMAGE_DIRECTORY_ENTRY_IAT] = (data_rva, len(data_sec))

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

    return bytes(buf), {"iat_slots": iat_slots, "rdata_va": rdata_va, "entry_va": entry_va, "meta": meta}


def _fn(a: Asm, name: str) -> int:
    return a.label(name)


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


def _emit_elf_pic_rel32_switch(
    a: Asm,
    prefix: str,
    table_va: int,
    case_vals: list[int],
    default_val: int,
    *,
    unsigned_bound: bool = True,
    omit_bound: bool = False,
) -> tuple[list[int], int]:
    """Emit standard GCC/LLVM PIC rel32 switch dispatch. Returns (target_vas, branch_va)."""
    if not omit_bound:
        a.emit(b"\x83\xff" + bytes([len(case_vals) - 1]))   # cmp edi, count-1
        a.jcc_short("a" if unsigned_bound else "g", f"{prefix}_def")
    a.emit(b"\x89\xf8")                                     # mov eax, edi
    a.lea_rdx_rip(table_va)                                 # lea rdx, [rip + table_va]
    a.emit(b"\x48\x63\x04\x82")                             # movsxd rax, dword ptr [rdx + rax*4]
    a.emit(b"\x48\x01\xd0")                                 # add rax, rdx
    branch_va = a.emit(b"\xff\xe0")                         # jmp rax
    targets: list[int] = []
    for i, val in enumerate(case_vals):
        targets.append(a.label(f"{prefix}_c{i}"))
        a.mov_eax_imm(val)
        a.emit(b"\xc3")
    def_va = a.label(f"{prefix}_def")
    a.mov_eax_imm(default_val)
    a.emit(b"\xc3")
    return targets, branch_va


def _pack_rel32_table(table_va: int, targets: list[int]) -> bytes:
    return b"".join(struct.pack("<i", t - table_va) for t in targets)


def _emit_diamond_chain(
    a: Asm,
    prefix: str,
    num_diamonds: int,
    *,
    win64: bool = False,
    with_loop: bool = False,
    extra_insns: bool = False,
) -> None:
    """Emit a deterministic chain of `num_diamonds` if/else blocks (3*num_diamonds + 1 blocks)."""
    # Cond reg: rdi (SysV) or rcx (Win64). Loop count: esi (SysV) or edx (Win64).
    test_prefix = b"\xf7\xc1" if win64 else b"\xf7\xc7"     # test ecx/edi, imm32
    a.emit(b"\x31\xc0")                                     # xor eax, eax
    for i in range(num_diamonds):
        mask = 1 << (i % 31)
        a.emit(test_prefix + struct.pack("<I", mask))
        a.jcc_short("e", f"{prefix}_e{i}")
        a.emit(b"\x05" + struct.pack("<I", i + 1))          # add eax, i+1
        a.emit(b"\x35" + struct.pack("<I", (i * 3 + 1) & 0xFFFF_FFFF))  # xor eax, ...
        if extra_insns:
            a.emit(b"\x83\xc0\x05")                         # add eax, 5
            a.emit(b"\x83\xf0\x09")                         # xor eax, 9
        a.jmp_short(f"{prefix}_j{i}")
        a.label(f"{prefix}_e{i}")
        a.emit(b"\x05" + struct.pack("<I", i + 101))        # add eax, i+101
        a.emit(b"\x35" + struct.pack("<I", (i * 5 + 3) & 0xFFFF_FFFF))  # xor eax, ...
        if extra_insns:
            a.emit(b"\x83\xc0\x07")                         # add eax, 7
            a.emit(b"\x83\xf0\x0b")                         # xor eax, 11
        a.label(f"{prefix}_j{i}")
    if with_loop:
        if win64:
            a.emit(b"\x85\xd2")                             # test edx, edx
            a.jcc_short("e", f"{prefix}_done")
            a.label(f"{prefix}_lp")
            a.emit(b"\x83\xc0\x03")                         # add eax, 3
            a.emit(b"\x83\xea\x01")                         # sub edx, 1
            a.jcc_short("ne", f"{prefix}_lp")
        else:
            a.emit(b"\x85\xf6")                             # test esi, esi
            a.jcc_short("e", f"{prefix}_done")
            a.label(f"{prefix}_lp")
            a.emit(b"\x83\xc0\x03")                         # add eax, 3
            a.emit(b"\x83\xee\x01")                         # sub esi, 1
            a.jcc_short("ne", f"{prefix}_lp")
        a.label(f"{prefix}_done")
    a.emit(b"\xc3")


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def gen_group1_loop_verified_calls(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "leaf_inc")
        a.emit(b"\x8d\x47\x01\xc3")                         # lea eax, [rdi+1]; ret
        _end_fn(a, "leaf_inc", s, fns)

        s = _fn(a, "leaf_double")
        a.emit(b"\x8d\x04\x3f\xc3")                         # lea eax, [rdi+rdi]; ret
        _end_fn(a, "leaf_double", s, fns)

        # Single verified leaf call in pre-test loop with callee-saved rbx/r12
        s = _fn(a, "loop_single_verified_call")
        a.emit(b"\x48\x83\xec\x18")                         # sub rsp, 0x18
        a.emit(b"\x48\x89\x5c\x24\x08")                     # mov [rsp+0x08], rbx
        a.emit(b"\x4c\x89\x64\x24\x10")                     # mov [rsp+0x10], r12
        a.emit(b"\x41\x89\xfc")                             # mov r12d, edi
        a.emit(b"\x89\xf3")                                 # mov ebx, esi
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "g1_s_done")
        a.label("g1_s_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32("leaf_inc")
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "g1_s_lp")
        a.label("g1_s_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")                     # mov rbx, [rsp+0x08]
        a.emit(b"\x4c\x8b\x64\x24\x10")                     # mov r12, [rsp+0x10]
        a.emit(b"\x48\x83\xc4\x18\xc3")                     # add rsp, 0x18; ret
        _end_fn(a, "loop_single_verified_call", s, fns)

        # Multi-call loop (leaf_inc + leaf_double) with accumulator join
        s = _fn(a, "loop_multi_call")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x4c\x89\x64\x24\x10")
        a.emit(b"\x41\x89\xfc")                             # mov r12d, edi
        a.emit(b"\x89\xf3")                                 # mov ebx, esi
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "g1_m_done")
        a.label("g1_m_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32("leaf_inc")
        a.emit(b"\x89\xc7")                                 # mov edi, eax
        a.call_rel32("leaf_double")
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "g1_m_lp")
        a.label("g1_m_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "loop_multi_call", s, fns)

        # Zero-iteration bypass loop joining pre-loop accumulator (rsi+3) & post-loop accumulator
        s = _fn(a, "loop_zero_trip_bypass")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x4c\x89\x64\x24\x10")
        a.emit(b"\x41\x89\xfc")                             # mov r12d, edi
        a.emit(b"\x8d\x5e\x03")                             # lea ebx, [rsi+3]
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "g1_z_done")
        a.label("g1_z_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32("leaf_inc")
        a.emit(b"\x01\xc3")                                 # add ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "g1_z_lp")
        a.label("g1_z_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "loop_zero_trip_bypass", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        targets = {n: {"va": va, "size": sz} for n, va, sz in fns if n.startswith("loop_")}
        meta = {"elf_functions": targets, "elf_leaves": {n: {"va": va, "size": sz} for n, va, sz in fns if n.startswith("leaf_")}}
        return a.finalize(), fns[2][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g1_loop_verified_calls.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, rdata_rva: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_leaf_inc")
        a.emit(b"\x8d\x41\x01\xc3")                         # lea eax, [rcx+1]; ret
        _end_fn(a, "pe_leaf_inc", s, fns)

        s = _fn(a, "pe_loop_single_verified_call")
        a.emit(b"\x48\x83\xec\x38")                         # sub rsp, 0x38
        a.emit(b"\x48\x89\x5c\x24\x20")                     # mov [rsp+0x20], rbx
        a.emit(b"\x4c\x89\x64\x24\x28")                     # mov [rsp+0x28], r12
        a.emit(b"\x41\x89\xcc")                             # mov r12d, ecx
        a.emit(b"\x89\xd3")                                 # mov ebx, edx
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "pe_g1_done")
        a.label("pe_g1_lp")
        a.emit(b"\x89\xd9")                                 # mov ecx, ebx
        a.call_rel32("pe_leaf_inc")
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "pe_g1_lp")
        a.label("pe_g1_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x20")
        a.emit(b"\x4c\x8b\x64\x24\x28")
        a.emit(b"\x48\x83\xc4\x38\xc3")
        _end_fn(a, "pe_loop_single_verified_call", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns if n.startswith("pe_loop_")}}
        return a.finalize(), fns[1][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g1_loop_verified_calls.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group2_loop_abi_calls(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "sysv_loop_abi_call")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")                     # save rbx
        a.emit(b"\x4c\x89\x64\x24\x10")                     # save r12
        a.emit(b"\x41\x89\xfc")                             # mov r12d, edi
        a.emit(b"\x89\xf3")                                 # mov ebx, esi
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "g2_s_done")
        a.label("g2_s_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "g2_s_lp")
        a.label("g2_s_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "sysv_loop_abi_call", s, fns)

        s = _fn(a, "sysv_loop_abi_zero_trip_join")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x4c\x89\x64\x24\x10")
        a.emit(b"\x41\x89\xfc")                             # mov r12d, edi
        a.emit(b"\x8d\x5e\x07")                             # lea ebx, [rsi+7]
        a.emit(b"\x85\xff")                                 # test edi, edi
        a.jcc_short("e", "g2_z_done")
        a.label("g2_z_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x01\xc3")                                 # add ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "g2_z_lp")
        a.label("g2_z_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "sysv_loop_abi_zero_trip_join", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=["step_fn"], code_builder=elf_builder)
    elf_path = out_dir / "g2_loop_abi_calls.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, rdata_rva: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_loop_abi_call")
        a.emit(b"\x48\x83\xec\x38")
        a.emit(b"\x48\x89\x5c\x24\x20")
        a.emit(b"\x4c\x89\x64\x24\x28")
        a.emit(b"\x41\x89\xcc")                             # mov r12d, ecx
        a.emit(b"\x89\xd3")                                 # mov ebx, edx
        a.emit(b"\x45\x85\xe4")                             # test r12d, r12d
        a.jcc_short("e", "pe_g2_done")
        a.label("pe_g2_lp")
        a.emit(b"\x89\xd9")                                 # mov ecx, ebx
        a.call_rip_mem(iat["step_fn"])
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x41\x83\xec\x01")                         # sub r12d, 1
        a.jcc_short("ne", "pe_g2_lp")
        a.label("pe_g2_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x20")
        a.emit(b"\x4c\x8b\x64\x24\x28")
        a.emit(b"\x48\x83\xc4\x38\xc3")
        _end_fn(a, "pe_loop_abi_call", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[("libstep.dll", ["step_fn"])], code_builder=pe_builder)
    pe_path = out_dir / "g2_loop_abi_calls.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group3_loop_clobber_negatives(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 1. Volatile rcx live across loop call (even with 0-trip bypass)
        s = _fn(a, "neg_sysv_volatile_rcx_loop")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x89\xf9")                                 # mov ecx, edi (VOLATILE!)
        a.emit(b"\x89\xf3")                                 # mov ebx, esi
        a.emit(b"\x85\xc9")                                 # test ecx, ecx
        a.jcc_short("e", "g3_rcx_done")
        a.label("g3_rcx_lp")
        a.emit(b"\x89\xdf")                                 # mov edi, ebx
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x89\xc3")                                 # mov ebx, eax
        a.emit(b"\x83\xe9\x01")                             # sub ecx, 1 (reads clobbered ecx!)
        a.jcc_short("ne", "g3_rcx_lp")
        a.label("g3_rcx_done")
        a.emit(b"\x89\xd8")                                 # mov eax, ebx
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "neg_sysv_volatile_rcx_loop", s, fns)

        # 2. Stack-pointer drift inside loop (sub rsp, 8 per iteration)
        s = _fn(a, "neg_sysv_stack_drift_loop")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x89\xfb")                                 # mov ebx, edi
        a.emit(b"\x85\xdb")                                 # test ebx, ebx
        a.jcc_short("e", "g3_sp_done")
        a.label("g3_sp_lp")
        a.emit(b"\x48\x83\xec\x08")                         # sub rsp, 8 (DRIFT!)
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x83\xeb\x01")                             # sub ebx, 1
        a.jcc_short("ne", "g3_sp_lp")
        a.label("g3_sp_done")
        a.emit(b"\x89\xd8")
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "neg_sysv_stack_drift_loop", s, fns)

        # 3. Aliased field read forwarded across escaping ABI call in loop
        s = _fn(a, "neg_sysv_alias_across_abi_loop")
        a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\x48\x89\x5c\x24\x08")                     # save rbx
        a.emit(b"\x4c\x89\x64\x24\x10")                     # save r12
        a.emit(b"\x4c\x89\x6c\x24\x18")                     # save r13
        a.emit(b"\x49\x89\xfc")                             # mov r12, rdi (ptr)
        a.emit(b"\x89\xf3")                                 # mov ebx, esi (n)
        a.emit(b"\x41\x89\x74\x24\x08")                     # mov dword ptr [r12+8], esi
        a.emit(b"\x45\x31\xed")                             # xor r13d, r13d
        a.emit(b"\x85\xdb")                                 # test ebx, ebx
        a.jcc_short("e", "g3_al_done")
        a.label("g3_al_lp")
        a.emit(b"\x4c\x89\xe7")                             # mov rdi, r12 (ptr escapes!)
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x45\x03\x6c\x24\x08")                     # add r13d, dword ptr [r12+8]
        a.emit(b"\x83\xeb\x01")                             # sub ebx, 1
        a.jcc_short("ne", "g3_al_lp")
        a.label("g3_al_done")
        a.emit(b"\x44\x89\xe8")                             # mov eax, r13d
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x4c\x8b\x6c\x24\x18")
        a.emit(b"\x48\x83\xc4\x28\xc3")
        _end_fn(a, "neg_sysv_alias_across_abi_loop", s, fns)

        # 4. Escaping stack slot address read across ABI call in loop
        s = _fn(a, "neg_sysv_stack_alias_loop")
        a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\x48\x89\x5c\x24\x10")                     # save rbx
        a.emit(b"\x4c\x89\x64\x24\x18")                     # save r12
        a.emit(b"\x89\xfb")                                 # mov ebx, edi
        a.emit(b"\x89\x74\x24\x08")                         # mov dword ptr [rsp+0x08], esi
        a.emit(b"\x45\x31\xe4")                             # xor r12d, r12d
        a.emit(b"\x85\xdb")                                 # test ebx, ebx
        a.jcc_short("e", "g3_sa_done")
        a.label("g3_sa_lp")
        a.emit(b"\x48\x8d\x7c\x24\x08")                     # lea rdi, [rsp+0x08] (escapes!)
        a.call_rel32(plt["step_fn"])
        a.emit(b"\x44\x03\x64\x24\x08")                     # add r12d, dword ptr [rsp+0x08]
        a.emit(b"\x83\xeb\x01")                             # sub ebx, 1
        a.jcc_short("ne", "g3_sa_lp")
        a.label("g3_sa_done")
        a.emit(b"\x44\x89\xe0")                             # mov eax, r12d
        a.emit(b"\x48\x8b\x5c\x24\x10")
        a.emit(b"\x4c\x8b\x64\x24\x18")
        a.emit(b"\x48\x83\xc4\x28\xc3")
        _end_fn(a, "neg_sysv_stack_alias_loop", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=["step_fn"], code_builder=elf_builder)
    elf_path = out_dir / "g3_loop_clobber_negatives.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, rdata_rva: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Win64 volatile xmm5 live across loop call
        s = _fn(a, "neg_win64_xmm5_live_loop")
        a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\x48\x89\x5c\x24\x20")                     # save rbx
        a.emit(b"\x89\xcb")                                 # mov ebx, ecx
        a.emit(b"\xf2\x0f\x10\xe8")                         # movsd xmm5, xmm0 (VOLATILE!)
        a.emit(b"\x85\xdb")                                 # test ebx, ebx
        a.jcc_short("e", "pe_g3_done")
        a.label("pe_g3_lp")
        a.call_rip_mem(iat["step_fn"])
        a.emit(b"\xf2\x0f\x58\xc5")                         # addsd xmm0, xmm5
        a.emit(b"\x83\xeb\x01")                             # sub ebx, 1
        a.jcc_short("ne", "pe_g3_lp")
        a.label("pe_g3_done")
        a.emit(b"\x48\x8b\x5c\x24\x20")
        a.emit(b"\x48\x83\xc4\x28\xc3")
        _end_fn(a, "neg_win64_xmm5_live_loop", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[("libstep.dll", ["step_fn"])], code_builder=pe_builder)
    pe_path = out_dir / "g3_loop_clobber_negatives.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group4_ro_jump_tables(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        jt_rel32_va = ro_va
        jt_abs64_va = ro_va + 16

        # 1. ELF64 PIC rel32 .rodata jump table
        s = _fn(a, "elf_pic_rel32_switch")
        t_rel32, b_rel32 = _emit_elf_pic_rel32_switch(a, "g4_r32", jt_rel32_va, [10, 20, 30, 40], 99)
        _end_fn(a, "elf_pic_rel32_switch", s, fns)

        # 2. ELF64 absolute 64-bit .rodata jump table (jmp [rdx + rax*8])
        s = _fn(a, "elf_abs64_switch")
        a.emit(b"\x83\xff\x03")                             # cmp edi, 3
        a.jcc_short("a", "g4_a64_def")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.lea_rdx_rip(jt_abs64_va)                          # lea rdx, [rip + jt_abs64_va]
        b_abs64 = a.emit(b"\xff\x24\xc2")                   # jmp qword ptr [rdx + rax*8]
        t_abs64: list[int] = []
        for i, val in enumerate([100, 200, 300, 400]):
            t_abs64.append(a.label(f"g4_a64_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g4_a64_def")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        _end_fn(a, "elf_abs64_switch", s, fns)

        ro_bytes = _pack_rel32_table(jt_rel32_va, t_rel32) + b"".join(struct.pack("<Q", t) for t in t_abs64)
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "elf_functions": {
                "elf_pic_rel32_switch": {
                    "va": fns[0][1], "size": fns[0][2],
                    "table_va": jt_rel32_va, "branch_va": b_rel32,
                    "entry_size": 4, "case_count": 4,
                    "targets": t_rel32, "provenance": "ro_pic_rel32",
                },
                "elf_abs64_switch": {
                    "va": fns[1][1], "size": fns[1][2],
                    "table_va": jt_abs64_va, "branch_va": b_abs64,
                    "entry_size": 8, "case_count": 4,
                    "targets": t_abs64, "provenance": "ro_abs64",
                },
            }
        }
        return a.finalize(), fns[0][1], fdes, syms, meta, ro_bytes, b""

    elf_data, elf_info = build_elf_image(plt_names=[], rodata_size=48, code_builder=elf_builder)
    elf_path = out_dir / "g4_ro_jump_tables.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, rdata_rva: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # MSVC x64 RVA32 jump table in .rdata
        s = _fn(a, "pe_rva32_switch")
        a.emit(b"\x83\xf9\x03")                             # cmp ecx, 3
        a.jcc_short("a", "pe_rva_def")
        a.emit(b"\x89\xc8")                                 # mov eax, ecx
        a.lea_r8_rip(PE_IMAGE_BASE)                         # lea r8, [rip + __ImageBase]
        a.emit(b"\x41\x8b\x94\x80" + struct.pack("<I", rdata_rva))  # mov edx, dword ptr [r8+rax*4+jt_rva]
        a.emit(b"\x4c\x01\xc2")                             # add rdx, r8
        b_pe = a.emit(b"\xff\xe2")                          # jmp rdx
        t_pe: list[int] = []
        for i, val in enumerate([11, 22, 33, 44]):
            t_pe.append(a.label(f"pe_rva_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("pe_rva_def")
        a.mov_eax_imm(77)
        a.emit(b"\xc3")
        _end_fn(a, "pe_rva32_switch", s, fns)

        rdata_tbl = b"".join(struct.pack("<I", t - PE_IMAGE_BASE) for t in t_pe)
        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "pe_functions": {
                "pe_rva32_switch": {
                    "va": fns[0][1], "size": fns[0][2],
                    "table_va": rdata_va, "branch_va": b_pe,
                    "entry_size": 4, "case_count": 4,
                    "targets": t_pe, "provenance": "ro_rva32",
                }
            }
        }
        return a.finalize(), fns[0][1], pdata, meta, rdata_tbl

    pe_data, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g4_ro_jump_tables.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group5_indirect_negatives(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        ro_unbounded_va = ro_va
        ro_signed_va = ro_va + 16
        ro_bad_va = ro_va + 32
        data_jt_va = data_va

        # 1. Writable .data jump table
        s = _fn(a, "neg_writable_data_jt")
        t_data, _ = _emit_elf_pic_rel32_switch(a, "g5_dw", data_jt_va, [1, 2, 3, 4], 0)
        _end_fn(a, "neg_writable_data_jt", s, fns)

        # 2. Unbounded .rodata jump table (missing cmp/ja)
        s = _fn(a, "neg_missing_bound_jt")
        t_unb, _ = _emit_elf_pic_rel32_switch(a, "g5_unb", ro_unbounded_va, [5, 6, 7, 8], 0, omit_bound=True)
        _end_fn(a, "neg_missing_bound_jt", s, fns)

        # 3. Signed upper-bound check only (cmp edi, 3; jg default)
        s = _fn(a, "neg_signed_bound_jt")
        t_sig, _ = _emit_elf_pic_rel32_switch(a, "g5_sig", ro_signed_va, [9, 10, 11, 12], 0, unsigned_bound=False)
        _end_fn(a, "neg_signed_bound_jt", s, fns)

        # 4. Out-of-code / invalid target in entry 2 (points into .rodata!)
        s = _fn(a, "neg_bad_target_jt")
        t_bad, _ = _emit_elf_pic_rel32_switch(a, "g5_bad", ro_bad_va, [13, 14, 15, 16], 0)
        _end_fn(a, "neg_bad_target_jt", s, fns)
        t_bad_patched = [t_bad[0], t_bad[1], ro_va, t_bad[3]]

        # 5. Unresolved indirect call via register: call rax; ret
        s = _fn(a, "neg_indirect_call_reg")
        a.emit(b"\xff\xd0\xc3")                             # call rax; ret
        _end_fn(a, "neg_indirect_call_reg", s, fns)

        # 6. Unresolved indirect call via memory: call [rdi + 8]; ret
        s = _fn(a, "neg_indirect_call_mem")
        a.emit(b"\xff\x57\x08\xc3")                         # call qword ptr [rdi+8]; ret
        _end_fn(a, "neg_indirect_call_mem", s, fns)

        ro_bytes = (
            _pack_rel32_table(ro_unbounded_va, t_unb)
            + _pack_rel32_table(ro_signed_va, t_sig)
            + _pack_rel32_table(ro_bad_va, t_bad_patched)
        )
        data_bytes = _pack_rel32_table(data_jt_va, t_data)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta, ro_bytes, data_bytes

    elf_data, elf_info = build_elf_image(plt_names=[], rodata_size=48, data_size=16, code_builder=elf_builder)
    elf_path = out_dir / "g5_indirect_negatives.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group6_large_regions(out_dir: Path) -> dict[str, Any]:
    # 58 diamonds = 175 blocks + 3-block loop = 178 blocks (>128, <512), >512 insns (<2048)
    num_diamonds = 58

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        s = _fn(a, "large_178_blocks")
        _emit_diamond_chain(a, "g6_e", num_diamonds, win64=False, with_loop=True, extra_insns=True)
        _end_fn(a, "large_178_blocks", s, fns)
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "elf_functions": {
                "large_178_blocks": {"va": fns[0][1], "size": fns[0][2], "expected_blocks_min": 150}
            }
        }
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], rx_max_pages=2, code_builder=elf_builder)
    elf_path = out_dir / "g6_large_regions.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, rdata_rva: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        s = _fn(a, "pe_large_178_blocks")
        _emit_diamond_chain(a, "g6_p", num_diamonds, win64=True, with_loop=True, extra_insns=True)
        _end_fn(a, "pe_large_178_blocks", s, fns)
        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "pe_functions": {
                "pe_large_178_blocks": {"va": fns[0][1], "size": fns[0][2], "expected_blocks_min": 150}
            }
        }
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], text_max_pages=2, code_builder=pe_builder)
    pe_path = out_dir / "g6_large_regions.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group7_region_budget(out_dir: Path) -> dict[str, Any]:
    # 180 diamonds = 541 blocks (>512 block limit), compact arms so insns <= 2048
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "over_512_blocks")
        a.emit(b"\x31\xc0")                                 # xor eax, eax
        for i in range(180):
            a.emit(b"\xf7\xc7" + struct.pack("<I", 1 << (i % 31)))  # test edi, mask
            a.jcc_short("e", f"g7_e{i}")
            a.emit(b"\x83\xc0\x01")                         # add eax, 1
            a.jmp_short(f"g7_j{i}")
            a.label(f"g7_e{i}")
            a.emit(b"\x83\xc0\x02")                         # add eax, 2
            a.label(f"g7_j{i}")
        a.emit(b"\xc3")
        _end_fn(a, "over_512_blocks", s, fns)

        # 3 diamonds = 10 basic blocks (clean Ready under default budget, Partial under --max-blocks 4)
        s = _fn(a, "budget_10_blocks")
        _emit_diamond_chain(a, "g7_b10", 3, win64=False, with_loop=False)
        _end_fn(a, "budget_10_blocks", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], rx_max_pages=2, code_builder=elf_builder)
    elf_path = out_dir / "g7_region_budget.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group8_partial_pseudocode(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 1. Modeled prefix + opaque cpuid
        s = _fn(a, "partial_cpuid_after_prefix")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.emit(b"\x83\xc0\x03")                             # add eax, 3
        a.emit(b"\x83\xf0\x05")                             # xor eax, 5
        a.emit(b"\x0f\xa2")                                 # cpuid (opaque!)
        a.emit(b"\xc3")
        _end_fn(a, "partial_cpuid_after_prefix", s, fns)

        # 2. Modeled prefix + unresolved indirect call
        s = _fn(a, "partial_indirect_call_after_prefix")
        a.emit(b"\x8d\x47\x01")                             # lea eax, [rdi+1]
        a.emit(b"\x41\x89\xc0")                             # mov r8d, eax
        a.emit(b"\xff\xd0")                                 # call rax (unresolved!)
        a.emit(b"\xc3")
        _end_fn(a, "partial_indirect_call_after_prefix", s, fns)

        # 3. Writable .data jump table
        s = _fn(a, "partial_writable_jt")
        t_data, _ = _emit_elf_pic_rel32_switch(a, "g8_dw", data_va, [10, 20, 30, 40], 0)
        _end_fn(a, "partial_writable_jt", s, fns)

        data_bytes = _pack_rel32_table(data_va, t_data)
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "elf_functions": {
                "partial_cpuid_after_prefix": {"va": fns[0][1], "size": fns[0][2], "expected_barrier": "opaque_instruction"},
                "partial_indirect_call_after_prefix": {"va": fns[1][1], "size": fns[1][2], "expected_barrier": "unresolved_indirect_call"},
                "partial_writable_jt": {"va": fns[2][1], "size": fns[2][2], "expected_barrier": "unresolved_indirect_jump"},
            }
        }
        return a.finalize(), fns[0][1], fdes, syms, meta, b"", data_bytes

    elf_data, elf_info = build_elf_image(plt_names=[], data_size=16, code_builder=elf_builder)
    elf_path = out_dir / "g8_partial_pseudocode.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group9_mixed_scoring(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "leaf_step")
        a.emit(b"\x8d\x47\x02\xc3")                         # lea eax, [rdi+2]; ret
        _end_fn(a, "leaf_step", s, fns)

        # Ready 1: loop calling verified leaf
        s = _fn(a, "ready_loop_call")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x4c\x89\x64\x24\x10")
        a.emit(b"\x41\x89\xfc")
        a.emit(b"\x89\xf3")
        a.emit(b"\x45\x85\xe4")
        a.jcc_short("e", "g9_done")
        a.label("g9_lp")
        a.emit(b"\x89\xdf")
        a.call_rel32("leaf_step")
        a.emit(b"\x89\xc3")
        a.emit(b"\x41\x83\xec\x01")
        a.jcc_short("ne", "g9_lp")
        a.label("g9_done")
        a.emit(b"\x89\xd8")
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x4c\x8b\x64\x24\x10")
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "ready_loop_call", s, fns)

        # Ready 2: RO PIC rel32 switch
        s = _fn(a, "ready_ro_switch")
        t_ro, b_ro = _emit_elf_pic_rel32_switch(a, "g9_sw", ro_va, [1, 3, 5, 7], 9)
        _end_fn(a, "ready_ro_switch", s, fns)

        # Partial 1: unresolved indirect call
        s = _fn(a, "partial_call_rax")
        a.emit(b"\x8d\x47\x04")                             # lea eax, [rdi+4]
        a.emit(b"\xff\xd0\xc3")                             # call rax; ret
        _end_fn(a, "partial_call_rax", s, fns)

        # Partial 2: opaque cpuid
        s = _fn(a, "partial_cpuid")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.emit(b"\x83\xc0\x07")                             # add eax, 7
        a.emit(b"\x0f\xa2\xc3")                             # cpuid; ret
        _end_fn(a, "partial_cpuid", s, fns)

        ro_bytes = _pack_rel32_table(ro_va, t_ro)
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "ready_functions": {
                "ready_loop_call": {"va": fns[1][1], "size": fns[1][2]},
                "ready_ro_switch": {
                    "va": fns[2][1], "size": fns[2][2],
                    "table_va": ro_va, "branch_va": b_ro, "targets": t_ro,
                },
            },
            "partial_functions": {
                "partial_call_rax": {"va": fns[3][1], "size": fns[3][2], "expected_barrier": "unresolved_indirect_call"},
                "partial_cpuid": {"va": fns[4][1], "size": fns[4][2], "expected_barrier": "opaque_instruction"},
            },
        }
        return a.finalize(), fns[1][1], fdes, syms, meta, ro_bytes, b""

    elf_data, elf_info = build_elf_image(plt_names=[], rodata_size=16, code_builder=elf_builder)
    elf_path = out_dir / "g9_mixed_scoring.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_group1_loop_verified_calls(out_dir)
    g2 = gen_group2_loop_abi_calls(out_dir)
    g3 = gen_group3_loop_clobber_negatives(out_dir)
    g4 = gen_group4_ro_jump_tables(out_dir)
    g5 = gen_group5_indirect_negatives(out_dir)
    g6 = gen_group6_large_regions(out_dir)
    g7 = gen_group7_region_budget(out_dir)
    g8 = gen_group8_partial_pseudocode(out_dir)
    g9 = gen_group9_mixed_scoring(out_dir)
    g10 = {
        "fixture_file": g9["file"],
        "ready_va": g9["ready_functions"]["ready_ro_switch"]["va"],
        "partial_va": g9["partial_functions"]["partial_call_rax"]["va"],
        "budget_fixture_file": g7["file"],
        "budget_va": g7["elf_functions"]["budget_10_blocks"]["va"],
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
        "stale_analysis_version": STALE_ANALYSIS_VERSION,
    }

    return {
        "suite": "r4.18.7",
        "contract": {
            "schema_version": EXPECTED_SCHEMA_VERSION,
            "analysis_version": EXPECTED_ANALYSIS_VERSION,
            "stale_analysis_version": STALE_ANALYSIS_VERSION,
            "default_max_blocks": 512,
            "default_max_insns": 2048,
            "jump_table_provenances": ["ro_pic_rel32", "ro_rva32", "ro_abs64"],
            "partial_barrier_kinds": [
                "opaque_instruction",
                "unresolved_indirect_jump",
                "unresolved_indirect_call",
                "ambiguous_exit",
                "decode_gap",
                "region_budget",
                "cancelled",
                "analysis_stop",
            ],
            "partial_row_kinds": [
                "block_header",
                "modeled_step",
                "barrier",
                "edge",
            ],
        },
        "groups": {
            "loop_verified_calls_and_joins": g1,
            "loop_abi_calls_and_callee_saves": g2,
            "loop_call_clobber_and_alias_negatives": g3,
            "ro_jump_table_switch_elf_and_pe": g4,
            "indirect_transfer_negatives": g5,
            "larger_regions_beyond_128_blocks": g6,
            "region_budget_and_cancellation": g7,
            "partial_pseudocode_source_linked": g8,
            "separate_partial_vs_ready_scoring": g9,
            "cache_version_17_and_mcp_parity": g10,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate passive R4.18.7 control fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true")
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")
    print(f"Generated R4.18.7 fixtures in {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
