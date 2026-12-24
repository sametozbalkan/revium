#!/usr/bin/env python3
"""Deterministic generator for R4.18.5 function boundaries & CFG control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r4185-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4185/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. elf_noreturn_import_and_neighbors      — stripped ELF64 .eh_frame + PLT __stack_chk_fail/abort + 0B neighbors
  2. pe_noreturn_import_and_traps           — PE32+ .pdata + IAT ExitProcess + int 0x29; ELF64 ud2 trap
  3. returning_lookalikes                   — local defined exit/abort/error/die/__stack_chk_fail + helper_ret + TerminateProcess
  4. uncertain_imports_and_ambiguous_exits  — unknown PLT/IAT with unwind + indirect jmp / int3 / hlt
  5. local_proven_noreturn_vs_mixed_and_cycles — stripped local_die vs maybe_die vs mutual recursion vs self-loop
  6. tail_calls_and_unbalanced_reject       — balanced PLT/IAT/sibling tail calls vs unbalanced reject vs unbalanced noreturn tail
  7. cold_fragments_named_and_stripped      — .cold teardown/loopback/abort in named + stripped ELF64 twins
  8. missing_unwind_data                    — ELF64 without .eh_frame & PE32+ without .pdata
  9. packed_neighbors_both_abis             — 0B-gap multi-function SysV ELF64 & Win64 PE32+
  10. cache_version_and_mcp_parity          — SQLite v5 analysis_version == 15 + live stdio MCP parity
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4185-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4185/reference.json")

EXPECTED_ANALYSIS_VERSION = 15
EXPECTED_SCHEMA_VERSION = 5
STALE_ANALYSIS_VERSION = 14

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400
PE_RDATA_RVA = 0x2000
PE_DATA_RVA = 0x3000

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

SHT_NULL = 0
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
    """Build valid PT_GNU_EH_FRAME header + CIE + FDEs at `meta_va`.

    FDEs are sorted by start VA as required by binary-search .eh_frame_hdr tables.
    Returns `(metadata_bytes, eh_frame_hdr_len)`.
    """
    sorted_fdes = sorted(fdes, key=lambda pair: pair[0])
    hdr_len = 12 + 8 * len(sorted_fdes)
    cie_off = align_up(hdr_len, 4)
    cie_bytes = bytes([
        16, 0, 0, 0,  # CIE length (excludes this 4-byte field)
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
    total_len = cie_off + len(cie_bytes) + 20 * len(sorted_fdes)
    meta = bytearray(total_len)

    meta[0] = 1     # version
    meta[1] = 0x1B  # eh_frame_ptr_enc: pcrel | sdata4
    meta[2] = 0x03  # fde_count_enc: udata4
    meta[3] = 0x3B  # table_enc: datarel | sdata4
    put_i32(meta, 4, (meta_va + cie_off) - (meta_va + 4))
    put32(meta, 8, len(sorted_fdes))

    meta[cie_off : cie_off + len(cie_bytes)] = cie_bytes
    for idx, (start_va, func_len) in enumerate(sorted_fdes):
        fde_off = cie_off + len(cie_bytes) + 20 * idx
        row_off = 12 + 8 * idx
        put_i32(meta, row_off, start_va - meta_va)
        put_i32(meta, row_off + 4, fde_off)
        put32(meta, fde_off, 16)  # FDE length
        put32(meta, fde_off + 4, fde_off + 4 - cie_off)  # CIE pointer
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

    def jmp_rel32(self, target: str | int) -> int:
        return self._rel(b"\xe9", target, 4)

    def jcc_short(self, cc: str, target: str | int) -> int:
        ops = {"e": b"\x74", "ne": b"\x75", "l": b"\x7c", "g": b"\x7f"}
        return self._rel(ops[cc], target, 1)

    def jcc_rel32(self, cc: str, target: str | int) -> int:
        ops = {"e": b"\x0f\x84", "ne": b"\x0f\x85", "l": b"\x0f\x8c", "g": b"\x0f\x8f"}
        return self._rel(ops[cc], target, 4)

    def call_rip_mem(self, slot_va: int) -> int:
        return self._rel(b"\xff\x15", slot_va, 4)

    def jmp_rip_mem(self, slot_va: int) -> int:
        return self._rel(b"\xff\x25", slot_va, 4)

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
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = False,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid ELF64 ET_EXEC with optional PLT/GOT, PT_GNU_EH_FRAME, and .symtab.

    `code_builder(text_va, plt_thunks)` must return `(code_bytes, entry_va, fdes, symbols, meta)`.
    - `fdes`: list of `(start_va, length)` tuples (used when `with_eh_frame=True`).
    - `symbols`: list of `(name, va, size, st_bind)` tuples (used when `with_symtab=True`).
    """
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    rx_file, rx_va = 0x2000, ELF_BASE_VA + 0x2000
    rw_file, rw_va = 0x3000, ELF_BASE_VA + 0x3000

    plt_stride = 16
    plt_area_size = align_up(max(len(plt_names) * plt_stride, 0x10), 0x100) if plt_names else 0
    plt_sec_va = rx_va
    text_va = rx_va + plt_area_size
    dynamic_va = rw_va
    got_plt_va = rw_va + 0x100

    plt_slots: dict[str, int] = {}
    plt_thunks: dict[str, int] = {}
    plt_sec = bytearray()
    for i, name in enumerate(plt_names):
        slot_va = got_plt_va + 24 + i * 8
        thunk_va = plt_sec_va + i * plt_stride
        plt_slots[name] = slot_va
        plt_thunks[name] = thunk_va
        plt_sec.extend(cet_plt_thunk(thunk_va, slot_va))

    code, entry_va, fdes, symbols, meta = code_builder(text_va, plt_thunks)
    rx_size = plt_area_size + len(code)
    assert rx_size <= 0x1000, f".text + .plt exceeded 4 KiB page: {rx_size:#x}"

    # Build RO blob: .dynsym/.dynstr/.rela.plt (if plt_names) + .eh_frame_hdr/.eh_frame (if with_eh_frame)
    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []
    dyn_entries: list[tuple[int, int]] = []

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
        rela_sec_idx = len(sections) + 1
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

    assert len(ro_blob) <= 0x1000, f"RO segment exceeded 4 KiB page: {len(ro_blob):#x}"
    if ro_blob:
        blobs.append((ro_file, bytes(ro_blob)))

    if plt_names:
        sections.append((".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16))
        blobs.append((rx_file, bytes(plt_sec)))

    text_sec_idx = len(sections) + 1
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + plt_area_size, len(code), 0, 0, 16, 0))
    blobs.append((rx_file + plt_area_size, code))

    rw_blob = b""
    if plt_names:
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        got_size = 8 * (3 + len(plt_names))
        rw_size = (got_plt_va - rw_va) + got_size
        rw_buf = bytearray(rw_size)
        rw_buf[0 : len(dynamic_bytes)] = dynamic_bytes
        rw_blob = bytes(rw_buf)
        blobs.append((rw_file, rw_blob))
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file, len(dynamic_bytes), 2, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))

    cur_file = align_up((rw_file + len(rw_blob)) if rw_blob else (rx_file + rx_size), 16)

    if with_symtab and symbols:
        # Place STB_LOCAL entries before STB_GLOBAL entries per ELF spec.
        locals_list = [s for s in symbols if s[3] == STB_LOCAL]
        globals_list = [s for s in symbols if s[3] != STB_LOCAL]
        ordered = locals_list + globals_list
        strtab, str_off = pack_strtab([s[0] for s in ordered])
        symtab = bytearray(24)  # STN_UNDEF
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
        phdrs.append((PT_DYNAMIC, PF_R | PF_W, rw_file, dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8))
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

    return bytes(buf), {"plt_thunks": plt_thunks, "plt_slots": plt_slots, "entry_va": entry_va, "meta": meta}


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]],
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid PE32+ AMD64 binary with optional IAT (multiple DLLs) and .pdata.

    `imports`: list of `(dll_name, [func_name, ...])`.
    `code_builder(text_va, iat_slots)` must return `(code_bytes, entry_va, pdata_vas, meta)`.
    - `pdata_vas`: list of `(begin_va, end_va)` tuples.
    - `iat_slots`: dict mapping `"DLL!Func"` (and bare `"Func"` if unique) -> slot VA.
    """
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA

    # Lay out IAT in .data at PE_DATA_RVA
    iat_slots: dict[str, int] = {}
    iat_layout: list[tuple[str, list[str], int]] = []
    cur_iat_off = 0
    for dll_name, funcs in imports:
        iat_rva = PE_DATA_RVA + cur_iat_off
        iat_layout.append((dll_name, funcs, iat_rva))
        for i, fname in enumerate(funcs):
            slot_va = PE_IMAGE_BASE + iat_rva + i * 8
            iat_slots[f"{dll_name}!{fname}"] = slot_va
            if fname not in iat_slots:
                iat_slots[fname] = slot_va
        cur_iat_off += 8 * (len(funcs) + 1)

    code, entry_va, pdata_vas, meta = code_builder(text_va, iat_slots)
    entry_rva = entry_va - PE_IMAGE_BASE

    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)

    rdata = bytearray()
    directories: dict[int, tuple[int, int]] = {}

    if with_pdata and pdata_vas:
        sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
        unwind_rva = PE_RDATA_RVA + len(rdata)
        rdata.extend(b"\x01\x00\x00\x00")  # minimal valid UNWIND_INFO v1, 0 prolog, 0 codes
        pdata_off = align_up(len(rdata), 4)
        rdata.extend(b"\x00" * (pdata_off - len(rdata)))
        pdata_rva = PE_RDATA_RVA + pdata_off
        for begin_va, end_va in sorted_pdata:
            begin_rva = begin_va - PE_IMAGE_BASE
            end_rva = end_va - PE_IMAGE_BASE
            rdata.extend(struct.pack("<III", begin_rva, end_rva, unwind_rva))
        directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (pdata_rva, len(sorted_pdata) * 12)

    data_sec = bytearray(cur_iat_off) if cur_iat_off else bytearray()
    if imports:
        pad = align_up(len(rdata), 4) - len(rdata)
        rdata.extend(b"\x00" * pad)
        imp_desc_off = len(rdata)
        imp_desc_rva = PE_RDATA_RVA + imp_desc_off
        rdata.extend(b"\x00" * (20 * (len(iat_layout) + 1)))

        def add_bytes(payload: bytes, align: int = 2) -> int:
            p = align_up(len(rdata), align) - len(rdata)
            rdata.extend(b"\x00" * p)
            off = len(rdata)
            rdata.extend(payload)
            return PE_RDATA_RVA + off

        for idx, (dll_name, funcs, iat_rva) in enumerate(iat_layout):
            hn_rvas = [add_bytes(b"\x00\x00" + fn.encode("ascii") + b"\x00", 2) for fn in funcs]
            dll_rva = add_bytes(dll_name.encode("ascii") + b"\x00", 1)
            ilt_vals = hn_rvas + [0]
            ilt_rva = add_bytes(b"".join(struct.pack("<Q", v) for v in ilt_vals), 8)
            struct.pack_into("<IIIII", rdata, imp_desc_off + idx * 20, ilt_rva, 0, 0, dll_rva, iat_rva)
            iat_off_in_data = iat_rva - PE_DATA_RVA
            for j, val in enumerate(ilt_vals):
                struct.pack_into("<Q", data_sec, iat_off_in_data + j * 8, val)

        directories[IMAGE_DIRECTORY_ENTRY_IMPORT] = (imp_desc_rva, 20 * (len(iat_layout) + 1))
        directories[IMAGE_DIRECTORY_ENTRY_IAT] = (PE_DATA_RVA, len(data_sec))

    secs: list[tuple[bytes, int, int, int, int, int, bytes]] = [
        (b".text\x00\x00\x00", text_vsize, PE_TEXT_RVA, text_raw, PE_TEXT_FILE,
         IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, code),
    ]
    cur_file = PE_TEXT_FILE + text_raw
    max_end_rva = align_up(PE_TEXT_RVA + text_vsize, 0x1000)

    if rdata:
        rv = len(rdata)
        rr = align_up(rv, 0x200)
        secs.append((b".rdata\x00\x00", rv, PE_RDATA_RVA, rr, cur_file,
                     IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, bytes(rdata)))
        cur_file += rr
        max_end_rva = max(max_end_rva, align_up(PE_RDATA_RVA + rv, 0x1000))

    if data_sec:
        dv = len(data_sec)
        dr = align_up(dv, 0x200)
        secs.append((b".data\x00\x00\x00", dv, PE_DATA_RVA, dr, cur_file,
                     IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, bytes(data_sec)))
        cur_file += dr
        max_end_rva = max(max_end_rva, align_up(PE_DATA_RVA + dv, 0x1000))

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

    return bytes(buf), {"iat_slots": iat_slots, "entry_va": entry_va, "meta": meta}


# ---------------------------------------------------------------------------
# Control group builders (1..10)
# ---------------------------------------------------------------------------

def gen_group1_elf_noreturn_import(out_dir: Path) -> dict[str, Any]:
    """Stripped ELF64 with .eh_frame + PLT (__stack_chk_fail, abort) and 0-byte neighbor gaps."""
    def builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        caller_canary = a.label("caller_canary")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x18")                      # sub rsp, 0x18
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("ne", "canary_fail")                 # jne .fail
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x48\x83\xc4\x18")                      # add rsp, 0x18
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        a.label("canary_fail")
        call_chk = a.call_rel32(plt["__stack_chk_fail"])
        neighbor_canary = a.label("neighbor_after_canary")  # 0-byte gap!
        a.mov_eax_imm(42)
        a.emit(b"\xc3")
        neighbor_canary_end = a.va()

        caller_abort = a.label("caller_unbalanced_abort")
        a.emit(b"\x53")                                  # push rbx
        call_abort = a.call_rel32(plt["abort"])
        neighbor_abort = a.label("neighbor_after_abort")  # 0-byte gap!
        a.mov_eax_imm(7)
        a.emit(b"\xc3")
        neighbor_abort_end = a.va()

        fdes = [
            (caller_canary, neighbor_canary - caller_canary),
            (neighbor_canary, neighbor_canary_end - neighbor_canary),
            (caller_abort, neighbor_abort - caller_abort),
            (neighbor_abort, neighbor_abort_end - neighbor_abort),
        ]
        meta = {
            "caller_canary_va": caller_canary,
            "call_chk_va": call_chk,
            "neighbor_after_canary_va": neighbor_canary,
            "neighbor_after_canary_end": neighbor_canary_end,
            "caller_abort_va": caller_abort,
            "call_abort_va": call_abort,
            "neighbor_after_abort_va": neighbor_abort,
            "neighbor_after_abort_end": neighbor_abort_end,
        }
        return a.finalize(), caller_canary, fdes, [], meta

    data, info = build_elf_image(
        plt_names=["__stack_chk_fail", "abort"],
        code_builder=builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    path = out_dir / "g1_elf_noreturn_import.elf"
    path.write_bytes(data)
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        "plt_thunks": info["plt_thunks"],
        **info["meta"],
    }


def gen_group2_pe_noreturn_and_traps(out_dir: Path) -> dict[str, Any]:
    """PE32+ Win64 .pdata + IAT ExitProcess + int 0x29, plus ELF64 ud2 trap."""
    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        win_caller_exit = a.label("win_caller_exit")
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x85\xc9")                              # test ecx, ecx
        a.jcc_short("ne", "exit_ok")                     # jne .ok
        call_exit_1 = a.call_rip_mem(iat["ExitProcess"])
        a.label("exit_ok")
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        a.emit(b"\xc3")                                  # ret
        win_caller_exit_end = a.va()

        win_guard_end = a.label("win_guard_end")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20
        call_exit_2 = a.call_rip_mem(iat["ExitProcess"])
        win_neighbor = a.label("win_neighbor")           # 0-byte gap!
        a.mov_eax_imm(99)
        a.emit(b"\xc3")
        win_neighbor_end = a.va()

        win_fastfail = a.label("win_fastfail")
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x85\xc9")                              # test ecx, ecx
        a.jcc_short("ne", "ff_ok")                       # jne .ok
        a.emit(b"\xb9\x02\x00\x00\x00")                  # mov ecx, 2
        int29_va = a.emit(b"\xcd\x29")                   # int 0x29 (__fastfail)
        a.label("ff_ok")
        a.mov_eax_imm(1)
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        a.emit(b"\xc3")                                  # ret
        win_after_trap = a.label("win_after_trap")       # 0-byte gap!
        a.mov_eax_imm(55)
        a.emit(b"\xc3")
        win_after_trap_end = a.va()

        pdata = [
            (win_caller_exit, win_caller_exit_end),
            (win_guard_end, win_neighbor),
            (win_neighbor, win_neighbor_end),
            (win_fastfail, win_after_trap),
            (win_after_trap, win_after_trap_end),
        ]
        meta = {
            "win_caller_exit_va": win_caller_exit,
            "call_exit_1_va": call_exit_1,
            "win_guard_end_va": win_guard_end,
            "call_exit_2_va": call_exit_2,
            "win_neighbor_va": win_neighbor,
            "win_neighbor_end": win_neighbor_end,
            "win_fastfail_va": win_fastfail,
            "int29_va": int29_va,
            "win_ff_ok_va": a.labels["ff_ok"],
            "win_after_trap_va": win_after_trap,
            "win_after_trap_end": win_after_trap_end,
        }
        return a.finalize(), win_caller_exit, pdata, meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["ExitProcess", "GetTickCount"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g2_pe_noreturn_and_traps.exe"
    pe_path.write_bytes(pe_data)

    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        elf_ud2 = a.label("elf_ud2_trap")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("ne", "ud2_ok")                      # jne .ok
        ud2_va = a.emit(b"\x0f\x0b")                     # ud2
        a.label("ud2_ok")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        elf_after_trap = a.label("elf_after_trap")       # 0-byte gap!
        a.mov_eax_imm(33)
        a.emit(b"\xc3")
        elf_after_trap_end = a.va()

        fdes = [
            (elf_ud2, elf_after_trap - elf_ud2),
            (elf_after_trap, elf_after_trap_end - elf_after_trap),
        ]
        meta = {
            "elf_ud2_va": elf_ud2,
            "ud2_va": ud2_va,
            "elf_ud2_ok_va": a.labels["ud2_ok"],
            "elf_after_trap_va": elf_after_trap,
            "elf_after_trap_end": elf_after_trap_end,
        }
        return a.finalize(), elf_ud2, fdes, [], meta

    elf_data, elf_info = build_elf_image(
        plt_names=[],
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    elf_path = out_dir / "g2_elf_ud2_trap.elf"
    elf_path.write_bytes(elf_data)

    return {
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        "pe_iat_slots": pe_info["iat_slots"],
        **pe_info["meta"],
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        **elf_info["meta"],
    }


def gen_group3_returning_lookalikes(out_dir: Path) -> dict[str, Any]:
    """Local defined exit/abort/error/die/__stack_chk_fail + dynamic helper_ret + PE TerminateProcess."""
    lookalike_names = ["exit", "abort", "error", "die", "__stack_chk_fail"]

    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int, int]] = []
        callee_vas: dict[str, int] = {}

        for name in lookalike_names:
            start = a.label(f"fn_{name}")
            a.emit(b"\x89\xf8")                          # mov eax, edi
            a.emit(b"\xc3")                              # ret
            end = a.va()
            callee_vas[name] = start
            fdes.append((start, end - start))
            syms.append((name, start, end - start, STB_LOCAL))

        callers: list[dict[str, Any]] = []
        for name in lookalike_names:
            c_start = a.label(f"caller_{name}")
            a.emit(b"\x53")                              # push rbx
            call_va = a.call_rel32(f"fn_{name}")
            after_va = a.emit(b"\x83\xc0\x05")           # add eax, 5
            a.emit(b"\x5b")                              # pop rbx
            a.emit(b"\xc3")                              # ret
            c_end = a.va()
            fdes.append((c_start, c_end - c_start))
            syms.append((f"caller_{name}", c_start, c_end - c_start, STB_GLOBAL))
            callers.append({
                "name": name,
                "caller_va": c_start,
                "call_va": call_va,
                "resume_va": after_va,
                "target_va": callee_vas[name],
                "kind": "local_symbol",
            })

        c_hlp = a.label("caller_helper_ret")
        a.emit(b"\x53")                                  # push rbx
        call_hlp = a.call_rel32(plt["helper_ret"])
        after_hlp = a.emit(b"\x83\xc0\x05")              # add eax, 5
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        c_hlp_end = a.va()
        fdes.append((c_hlp, c_hlp_end - c_hlp))
        syms.append(("caller_helper_ret", c_hlp, c_hlp_end - c_hlp, STB_GLOBAL))
        callers.append({
            "name": "helper_ret",
            "caller_va": c_hlp,
            "call_va": call_hlp,
            "resume_va": after_hlp,
            "target_va": plt["helper_ret"],
            "kind": "dynamic_import",
        })

        return a.finalize(), callers[0]["caller_va"], fdes, syms, {"callers": callers}

    elf_data, elf_info = build_elf_image(
        plt_names=["helper_ret"],
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=True,
    )
    elf_path = out_dir / "g3_elf_returning_lookalikes.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        c_term = a.label("win_caller_terminate")
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        call_va = a.call_rip_mem(iat["TerminateProcess"])
        after_va = a.emit(b"\x83\xc0\x03")               # add eax, 3
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        a.emit(b"\xc3")                                  # ret
        c_term_end = a.va()
        meta = {
            "win_caller_terminate_va": c_term,
            "win_call_terminate_va": call_va,
            "win_resume_terminate_va": after_va,
        }
        return a.finalize(), c_term, [(c_term, c_term_end)], meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["TerminateProcess"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g3_pe_terminate_process.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "elf_callers": elf_info["meta"]["callers"],
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **pe_info["meta"],
    }


def gen_group4_uncertain_and_ambiguous(out_dir: Path) -> dict[str, Any]:
    """Unknown PLT/IAT imports with unwind + ambiguous indirect jmp / int3 / hlt."""
    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        caller_unk = a.label("caller_unknown_imp")
        a.emit(b"\x53")                                  # push rbx
        call_unk = a.call_rel32(plt["mystery_fn"])
        nbr_unk = a.label("neighbor_unknown")            # 0-byte gap!
        a.mov_eax_imm(11)
        a.emit(b"\xc3")
        nbr_unk_end = a.va()

        ambig_jmp = a.label("ambig_indirect_jmp")
        jmp_rax_va = a.emit(b"\xff\xe0")                 # jmp rax
        ambig_jmp_end = a.va()

        ambig_int3 = a.label("ambig_int3")
        a.emit(b"\x53")                                  # push rbx
        int3_va = a.emit(b"\xcc")                        # int3
        ambig_int3_end = a.va()

        ambig_hlt = a.label("ambig_hlt")
        a.emit(b"\x53")                                  # push rbx
        hlt_va = a.emit(b"\xf4")                         # hlt
        ambig_hlt_end = a.va()

        fdes = [
            (caller_unk, nbr_unk - caller_unk),
            (nbr_unk, nbr_unk_end - nbr_unk),
            (ambig_jmp, ambig_jmp_end - ambig_jmp),
            (ambig_int3, ambig_int3_end - ambig_int3),
            (ambig_hlt, ambig_hlt_end - ambig_hlt),
        ]
        meta = {
            "elf_caller_unknown_va": caller_unk,
            "elf_call_unknown_va": call_unk,
            "elf_neighbor_unknown_va": nbr_unk,
            "elf_neighbor_unknown_end": nbr_unk_end,
            "ambig_jmp_va": ambig_jmp,
            "jmp_rax_va": jmp_rax_va,
            "ambig_int3_va": ambig_int3,
            "int3_va": int3_va,
            "ambig_hlt_va": ambig_hlt,
            "hlt_va": hlt_va,
        }
        return a.finalize(), caller_unk, fdes, [], meta

    elf_data, elf_info = build_elf_image(
        plt_names=["mystery_fn"],
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    elf_path = out_dir / "g4_elf_uncertain_ambiguous.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        win_unk = a.label("win_unknown_imp")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20
        call_unk = a.call_rip_mem(iat["MysteryApi"])
        win_nbr = a.label("win_neighbor_unknown")        # 0-byte gap!
        a.mov_eax_imm(12)
        a.emit(b"\xc3")
        win_nbr_end = a.va()
        meta = {
            "pe_caller_unknown_va": win_unk,
            "pe_call_unknown_va": call_unk,
            "pe_neighbor_unknown_va": win_nbr,
            "pe_neighbor_unknown_end": win_nbr_end,
        }
        return a.finalize(), win_unk, [(win_unk, win_nbr), (win_nbr, win_nbr_end)], meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["MysteryApi"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g4_pe_uncertain_import.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        **elf_info["meta"],
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **pe_info["meta"],
    }


def gen_group5_local_proven_and_cycles(out_dir: Path) -> dict[str, Any]:
    """Stripped ELF64: proven local_die vs mixed local_maybe_die vs mutual recursion vs self-loop."""
    def builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        local_die = a.label("local_die")
        a.emit(b"\x55")                                  # push rbp
        local_die_abort_call = a.call_rel32(plt["abort"])
        local_die_end = a.va()

        caller_local_die = a.label("caller_local_die")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("e", "do_die")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        a.label("do_die")
        call_local_die = a.call_rel32("local_die")
        neighbor_local = a.label("neighbor_local")       # 0-byte gap!
        a.mov_eax_imm(5)
        a.emit(b"\xc3")
        neighbor_local_end = a.va()

        local_maybe_die = a.label("local_maybe_die")
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("e", "maybe_die")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("maybe_die")
        a.call_rel32(plt["abort"])
        local_maybe_die_end = a.va()

        caller_maybe_die = a.label("caller_maybe_die")
        a.emit(b"\x53")                                  # push rbx
        call_maybe_die = a.call_rel32("local_maybe_die")
        resume_maybe_die = a.emit(b"\x83\xc0\x02")       # add eax, 2
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        caller_maybe_die_end = a.va()

        # Pure mutual recursion cycle (NO ret, NO proven noreturn exit)
        mutual_a = a.label("mutual_a")
        a.call_rel32("mutual_b")
        a.emit(b"\x90")                                  # nop
        a.jmp_rel32("mutual_a")
        mutual_a_end = a.va()

        mutual_b = a.label("mutual_b")
        a.call_rel32("mutual_a")
        a.emit(b"\x90")                                  # nop
        a.jmp_rel32("mutual_b")
        mutual_b_end = a.va()

        # Pure self-loop (NO ret, NO proven noreturn exit)
        infloop = a.label("infinite_loop")
        a.jmp_rel32("infinite_loop")
        infloop_end = a.va()

        caller_mutual = a.label("caller_mutual")
        a.emit(b"\x53")                                  # push rbx
        call_mutual = a.call_rel32("mutual_a")
        resume_mutual = a.emit(b"\x5b")                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        caller_mutual_end = a.va()

        caller_infloop = a.label("caller_infloop")
        a.emit(b"\x53")                                  # push rbx
        call_infloop = a.call_rel32("infinite_loop")
        resume_infloop = a.emit(b"\x5b")                 # pop rbx
        a.emit(b"\xc3")                                  # ret
        caller_infloop_end = a.va()

        fdes = [
            (local_die, local_die_end - local_die),
            (caller_local_die, neighbor_local - caller_local_die),
            (neighbor_local, neighbor_local_end - neighbor_local),
            (local_maybe_die, local_maybe_die_end - local_maybe_die),
            (caller_maybe_die, caller_maybe_die_end - caller_maybe_die),
            (mutual_a, mutual_a_end - mutual_a),
            (mutual_b, mutual_b_end - mutual_b),
            (infloop, infloop_end - infloop),
            (caller_mutual, caller_mutual_end - caller_mutual),
            (caller_infloop, caller_infloop_end - caller_infloop),
        ]
        meta = {
            "local_die_va": local_die,
            "local_die_abort_call_va": local_die_abort_call,
            "caller_local_die_va": caller_local_die,
            "call_local_die_va": call_local_die,
            "neighbor_local_va": neighbor_local,
            "neighbor_local_end": neighbor_local_end,
            "local_maybe_die_va": local_maybe_die,
            "caller_maybe_die_va": caller_maybe_die,
            "call_maybe_die_va": call_maybe_die,
            "resume_maybe_die_va": resume_maybe_die,
            "mutual_a_va": mutual_a,
            "mutual_b_va": mutual_b,
            "infinite_loop_va": infloop,
            "caller_mutual_va": caller_mutual,
            "call_mutual_va": call_mutual,
            "resume_mutual_va": resume_mutual,
            "caller_infloop_va": caller_infloop,
            "call_infloop_va": call_infloop,
            "resume_infloop_va": resume_infloop,
        }
        return a.finalize(), caller_local_die, fdes, [], meta

    data, info = build_elf_image(
        plt_names=["abort"],
        code_builder=builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    path = out_dir / "g5_elf_local_proven_cycles.elf"
    path.write_bytes(data)
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        **info["meta"],
    }


def gen_group6_tail_calls(out_dir: Path) -> dict[str, Any]:
    """Balanced PLT/IAT/sibling tail calls vs unbalanced reject vs unbalanced noreturn tail."""
    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        sib = a.label("sibling_fn")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x83\xc0\x04")                          # add eax, 4
        a.emit(b"\xc3")                                  # ret
        sib_end = a.va()

        tail_plt = a.label("elf_tail_plt")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        tail_plt_jmp = a.jmp_rel32(plt["helper_ret"])
        tail_plt_end = a.va()

        tail_sib = a.label("elf_tail_sibling")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        tail_sib_jmp = a.jmp_rel32("sibling_fn")
        tail_sib_end = a.va()

        tail_unbal_sib = a.label("elf_tail_unbal_sibling")
        a.emit(b"\x53")                                  # push rbx (unbalanced!)
        tail_unbal_sib_jmp = a.jmp_rel32("sibling_fn")
        tail_unbal_sib_end = a.va()

        tail_unbal_nr = a.label("elf_tail_unbal_noreturn")
        a.emit(b"\x53")                                  # push rbx (ok for noreturn!)
        tail_unbal_nr_jmp = a.jmp_rel32(plt["abort"])
        tail_unbal_nr_end = a.va()

        fdes = [
            (sib, sib_end - sib),
            (tail_plt, tail_plt_end - tail_plt),
            (tail_sib, tail_sib_end - tail_sib),
            (tail_unbal_sib, tail_unbal_sib_end - tail_unbal_sib),
            (tail_unbal_nr, tail_unbal_nr_end - tail_unbal_nr),
        ]
        meta = {
            "elf_sibling_va": sib,
            "elf_sibling_end": sib_end,
            "elf_tail_plt_va": tail_plt,
            "elf_tail_plt_jmp_va": tail_plt_jmp,
            "elf_tail_sib_va": tail_sib,
            "elf_tail_sib_jmp_va": tail_sib_jmp,
            "elf_tail_unbal_sib_va": tail_unbal_sib,
            "elf_tail_unbal_sib_jmp_va": tail_unbal_sib_jmp,
            "elf_tail_unbal_nr_va": tail_unbal_nr,
            "elf_tail_unbal_nr_jmp_va": tail_unbal_nr_jmp,
        }
        return a.finalize(), tail_plt, fdes, [], meta

    elf_data, elf_info = build_elf_image(
        plt_names=["helper_ret", "abort"],
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    elf_path = out_dir / "g6_elf_tail_calls.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        sib = a.label("win_sibling_fn")
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x83\xc0\x06")                          # add eax, 6
        a.emit(b"\xc3")                                  # ret
        sib_end = a.va()

        tail_iat = a.label("win_tail_iat")
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        tail_iat_jmp = a.jmp_rip_mem(iat["GetTickCount"])
        tail_iat_end = a.va()

        tail_sib = a.label("win_tail_sibling")
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        tail_sib_jmp = a.jmp_rel32("win_sibling_fn")
        tail_sib_end = a.va()

        tail_unbal_sib = a.label("win_tail_unbal_sibling")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20 (unbalanced!)
        tail_unbal_sib_jmp = a.jmp_rel32("win_sibling_fn")
        tail_unbal_sib_end = a.va()

        tail_unbal_nr = a.label("win_tail_unbal_noreturn")
        a.emit(b"\x53")                                  # push rbx (ok for noreturn!)
        tail_unbal_nr_jmp = a.jmp_rip_mem(iat["ExitProcess"])
        tail_unbal_nr_end = a.va()

        pdata = [
            (sib, sib_end),
            (tail_iat, tail_iat_end),
            (tail_sib, tail_sib_end),
            (tail_unbal_sib, tail_unbal_sib_end),
            (tail_unbal_nr, tail_unbal_nr_end),
        ]
        meta = {
            "pe_sibling_va": sib,
            "pe_sibling_end": sib_end,
            "pe_tail_iat_va": tail_iat,
            "pe_tail_iat_jmp_va": tail_iat_jmp,
            "pe_tail_sib_va": tail_sib,
            "pe_tail_sib_jmp_va": tail_sib_jmp,
            "pe_tail_unbal_sib_va": tail_unbal_sib,
            "pe_tail_unbal_sib_jmp_va": tail_unbal_sib_jmp,
            "pe_tail_unbal_nr_va": tail_unbal_nr,
            "pe_tail_unbal_nr_jmp_va": tail_unbal_nr_jmp,
        }
        return a.finalize(), tail_iat, pdata, meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["GetTickCount", "ExitProcess"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g6_pe_tail_calls.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        **elf_info["meta"],
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **pe_info["meta"],
    }


def gen_group7_cold_fragments(out_dir: Path) -> dict[str, Any]:
    """Named and stripped ELF64 twins with .cold teardown, loopback, and abort fragments."""
    def builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        # Hot bodies
        hot_td = a.label("hot_teardown")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        td_jcc = a.jcc_rel32("e", "hot_teardown.cold")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        hot_td_end = a.va()

        hot_lb = a.label("hot_loopback")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        lb_jcc = a.jcc_rel32("e", "hot_loopback.cold")
        a.label("lb_resume")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        hot_lb_end = a.va()

        hot_ab = a.label("hot_cold_abort")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        ab_jcc = a.jcc_rel32("e", "hot_cold_abort.cold")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        hot_ab_end = a.va()

        # Spacer separating hot & cold FDE regions
        a.align(16, b"\xcc")

        # Cold fragments (each with its own FDE!)
        cold_td = a.label("hot_teardown.cold")
        a.mov_eax_imm(0)
        a.emit(b"\x5b")                                  # pop rbx (tears down parent frame!)
        a.emit(b"\xc3")                                  # ret
        cold_td_end = a.va()

        cold_lb = a.label("hot_loopback.cold")
        a.emit(b"\xbf\x09\x00\x00\x00")                  # mov edi, 9
        a.jmp_rel32("lb_resume")                         # jumps back into parent FDE!
        cold_lb_end = a.va()

        cold_ab = a.label("hot_cold_abort.cold")
        cold_ab_call = a.call_rel32(plt["__stack_chk_fail"])
        cold_ab_end = a.va()

        fdes = [
            (hot_td, hot_td_end - hot_td),
            (hot_lb, hot_lb_end - hot_lb),
            (hot_ab, hot_ab_end - hot_ab),
            (cold_td, cold_td_end - cold_td),
            (cold_lb, cold_lb_end - cold_lb),
            (cold_ab, cold_ab_end - cold_ab),
        ]
        syms = [
            ("hot_teardown", hot_td, hot_td_end - hot_td, STB_GLOBAL),
            ("hot_loopback", hot_lb, hot_lb_end - hot_lb, STB_GLOBAL),
            ("hot_cold_abort", hot_ab, hot_ab_end - hot_ab, STB_GLOBAL),
            ("hot_teardown.cold", cold_td, cold_td_end - cold_td, STB_LOCAL),
            ("hot_loopback.cold", cold_lb, cold_lb_end - cold_lb, STB_LOCAL),
            ("hot_cold_abort.cold", cold_ab, cold_ab_end - cold_ab, STB_LOCAL),
        ]
        meta = {
            "hot_teardown_va": hot_td,
            "hot_teardown_branch_va": td_jcc,
            "cold_teardown_va": cold_td,
            "hot_loopback_va": hot_lb,
            "hot_loopback_branch_va": lb_jcc,
            "cold_loopback_va": cold_lb,
            "hot_cold_abort_va": hot_ab,
            "hot_cold_abort_branch_va": ab_jcc,
            "cold_abort_va": cold_ab,
            "cold_abort_call_va": cold_ab_call,
        }
        return a.finalize(), hot_td, fdes, syms, meta

    named_data, named_info = build_elf_image(
        plt_names=["__stack_chk_fail"],
        code_builder=builder,
        with_eh_frame=True,
        with_symtab=True,
    )
    stripped_data, _ = build_elf_image(
        plt_names=["__stack_chk_fail"],
        code_builder=builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    named_path = out_dir / "g7_elf_cold_named.elf"
    stripped_path = out_dir / "g7_elf_cold_stripped.elf"
    named_path.write_bytes(named_data)
    stripped_path.write_bytes(stripped_data)

    return {
        "named_file": named_path.name,
        "named_sha256": sha256_bytes(named_data),
        "stripped_file": stripped_path.name,
        "stripped_sha256": sha256_bytes(stripped_data),
        **named_info["meta"],
    }


def gen_group8_missing_unwind(out_dir: Path) -> dict[str, Any]:
    """ELF64 with NO .eh_frame/.symtab and PE32+ with NO .pdata/exports."""
    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        local_br = a.label("elf_local_branch")
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("ne", "elf_arm")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("elf_arm")
        a.mov_eax_imm(2)
        a.emit(b"\xc3")
        a.align(16)

        nr_fn = a.label("elf_noreturn_no_unwind")
        a.emit(b"\x53")                                  # push rbx
        nr_call = a.call_rel32(plt["__stack_chk_fail"])
        nr_nbr = a.label("elf_neighbor_no_unwind")       # 0-byte gap!
        a.mov_eax_imm(88)
        a.emit(b"\xc3")
        a.align(16)

        unk_fn = a.label("elf_unknown_no_unwind")
        a.emit(b"\x53")                                  # push rbx
        unk_call = a.call_rel32(plt["mystery_fn"])
        unk_nbr = a.label("elf_neighbor_unk_no_unwind")  # 0-byte gap!
        a.mov_eax_imm(89)
        a.emit(b"\xc3")

        meta = {
            "elf_local_branch_va": local_br,
            "elf_noreturn_va": nr_fn,
            "elf_noreturn_call_va": nr_call,
            "elf_neighbor_nr_va": nr_nbr,
            "elf_unknown_va": unk_fn,
            "elf_unknown_call_va": unk_call,
            "elf_neighbor_unk_va": unk_nbr,
        }
        return a.finalize(), local_br, [], [], meta

    elf_data, elf_info = build_elf_image(
        plt_names=["__stack_chk_fail", "mystery_fn"],
        code_builder=elf_builder,
        with_eh_frame=False,
        with_symtab=False,
    )
    elf_path = out_dir / "g8_elf_no_unwind.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        local_br = a.label("pe_local_branch")
        a.emit(b"\x85\xc9")                              # test ecx, ecx
        a.jcc_short("ne", "pe_arm")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("pe_arm")
        a.mov_eax_imm(2)
        a.emit(b"\xc3")
        a.align(16)

        nr_fn = a.label("pe_noreturn_no_unwind")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20
        nr_call = a.call_rip_mem(iat["ExitProcess"])
        nr_nbr = a.label("pe_neighbor_no_unwind")        # 0-byte gap!
        a.mov_eax_imm(88)
        a.emit(b"\xc3")
        a.align(16)

        unk_fn = a.label("pe_unknown_no_unwind")
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20
        unk_call = a.call_rip_mem(iat["MysteryApi"])
        unk_nbr = a.label("pe_neighbor_unk_no_unwind")   # 0-byte gap!
        a.mov_eax_imm(89)
        a.emit(b"\xc3")

        meta = {
            "pe_local_branch_va": local_br,
            "pe_noreturn_va": nr_fn,
            "pe_noreturn_call_va": nr_call,
            "pe_neighbor_nr_va": nr_nbr,
            "pe_unknown_va": unk_fn,
            "pe_unknown_call_va": unk_call,
            "pe_neighbor_unk_va": unk_nbr,
        }
        return a.finalize(), local_br, [], meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["ExitProcess", "MysteryApi"])],
        code_builder=pe_builder,
        with_pdata=False,
    )
    pe_path = out_dir / "g8_pe_no_unwind.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        **elf_info["meta"],
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **pe_info["meta"],
    }


def gen_group9_packed_neighbors(out_dir: Path) -> dict[str, Any]:
    """Tightly packed (0-byte gap!) multi-function ELF64 (SysV) and PE32+ (Win64)."""
    def elf_builder(text_va: int, plt: dict[str, int]):
        a = Asm(text_va)
        fn_nr = a.label("fn_noreturn")
        a.emit(b"\x41\x54")                              # push r12
        a.emit(b"\x53")                                  # push rbx
        nr_call = a.call_rel32(plt["__stack_chk_fail"])

        fn_na = a.label("fn_neighbor_a")                 # 0-byte gap!
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x83\xc0\x01")                          # add eax, 1
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret

        fn_st = a.label("fn_sibling_tail")               # 0-byte gap!
        a.emit(b"\x41\x54")                              # push r12
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\x41\x5c")                              # pop r12
        st_jmp = a.jmp_rel32("fn_neighbor_b")

        fn_nb = a.label("fn_neighbor_b")                 # 0-byte gap!
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x83\xc0\x02")                          # add eax, 2
        a.emit(b"\xc3")                                  # ret

        fn_cp = a.label("fn_cold_parent")                # 0-byte gap!
        a.emit(b"\x53")                                  # push rbx
        a.emit(b"\x85\xff")                              # test edi, edi
        cp_jcc = a.jcc_rel32("e", "fn_cold_child")
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret

        fn_nc = a.label("fn_neighbor_c")                 # 0-byte gap!
        a.emit(b"\x41\x54")                              # push r12
        a.emit(b"\x89\xf8")                              # mov eax, edi
        a.emit(b"\x83\xc0\x03")                          # add eax, 3
        a.emit(b"\x41\x5c")                              # pop r12
        a.emit(b"\xc3")                                  # ret
        fn_nc_end = a.va()

        a.align(16, b"\xcc")
        fn_cold = a.label("fn_cold_child")
        a.mov_eax_imm(0)
        a.emit(b"\x5b")                                  # pop rbx
        a.emit(b"\xc3")                                  # ret
        fn_cold_end = a.va()

        fns = {
            "fn_noreturn": [fn_nr, fn_na],
            "fn_neighbor_a": [fn_na, fn_st],
            "fn_sibling_tail": [fn_st, fn_nb],
            "fn_neighbor_b": [fn_nb, fn_cp],
            "fn_cold_parent": [fn_cp, fn_nc],
            "fn_neighbor_c": [fn_nc, fn_nc_end],
            "fn_cold_child": [fn_cold, fn_cold_end],
        }
        fdes = [(s, e - s) for s, e in fns.values()]
        meta = {
            "elf_functions": fns,
            "elf_nr_call_va": nr_call,
            "elf_st_jmp_va": st_jmp,
            "elf_cp_branch_va": cp_jcc,
        }
        return a.finalize(), fn_nr, fdes, [], meta

    elf_data, elf_info = build_elf_image(
        plt_names=["__stack_chk_fail"],
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=False,
    )
    elf_path = out_dir / "g9_elf_packed_neighbors.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int]):
        a = Asm(text_va)
        fn_nr = a.label("fn_noreturn")
        a.emit(b"\x53\x56\x57")                          # push rbx; push rsi; push rdi
        a.emit(b"\x48\x83\xec\x20")                      # sub rsp, 0x20
        nr_call = a.call_rip_mem(iat["ExitProcess"])

        fn_na = a.label("fn_neighbor_a")                 # 0-byte gap!
        a.emit(b"\x53\x56\x57\x48\x83\xec\x20")
        a.emit(b"\x89\xc8\x83\xc0\x01")                  # mov eax, ecx; add eax, 1
        a.emit(b"\x48\x83\xc4\x20\x5f\x5e\x5b\xc3")

        fn_st = a.label("fn_sibling_tail")               # 0-byte gap!
        a.emit(b"\x53\x56\x57\x48\x83\xec\x20")
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x48\x83\xc4\x20\x5f\x5e\x5b")
        st_jmp = a.jmp_rel32("fn_neighbor_b")

        fn_nb = a.label("fn_neighbor_b")                 # 0-byte gap!
        a.emit(b"\x89\xc8\x83\xc0\x02\xc3")              # mov eax, ecx; add eax, 2; ret

        fn_cp = a.label("fn_cold_parent")                # 0-byte gap!
        a.emit(b"\x53\x56\x57\x48\x83\xec\x20")
        a.emit(b"\x85\xc9")                              # test ecx, ecx
        cp_jcc = a.jcc_rel32("e", "fn_cold_child")
        a.emit(b"\x89\xc8")                              # mov eax, ecx
        a.emit(b"\x48\x83\xc4\x20\x5f\x5e\x5b\xc3")

        fn_nc = a.label("fn_neighbor_c")                 # 0-byte gap!
        a.emit(b"\x53\x48\x83\xec\x20")
        a.emit(b"\x89\xc8\x83\xc0\x03")                  # mov eax, ecx; add eax, 3
        a.emit(b"\x48\x83\xc4\x20\x5b\xc3")
        fn_nc_end = a.va()

        a.align(16, b"\xcc")
        fn_cold = a.label("fn_cold_child")
        a.mov_eax_imm(0)
        a.emit(b"\x48\x83\xc4\x20\x5f\x5e\x5b\xc3")
        fn_cold_end = a.va()

        fns = {
            "fn_noreturn": [fn_nr, fn_na],
            "fn_neighbor_a": [fn_na, fn_st],
            "fn_sibling_tail": [fn_st, fn_nb],
            "fn_neighbor_b": [fn_nb, fn_cp],
            "fn_cold_parent": [fn_cp, fn_nc],
            "fn_neighbor_c": [fn_nc, fn_nc_end],
            "fn_cold_child": [fn_cold, fn_cold_end],
        }
        pdata = [(s, e) for s, e in fns.values()]
        meta = {
            "pe_functions": fns,
            "pe_nr_call_va": nr_call,
            "pe_st_jmp_va": st_jmp,
            "pe_cp_branch_va": cp_jcc,
        }
        return a.finalize(), fn_nr, pdata, meta

    pe_data, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["ExitProcess"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g9_pe_packed_neighbors.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        **elf_info["meta"],
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **pe_info["meta"],
    }


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_group1_elf_noreturn_import(out_dir)
    g2 = gen_group2_pe_noreturn_and_traps(out_dir)
    g3 = gen_group3_returning_lookalikes(out_dir)
    g4 = gen_group4_uncertain_and_ambiguous(out_dir)
    g5 = gen_group5_local_proven_and_cycles(out_dir)
    g6 = gen_group6_tail_calls(out_dir)
    g7 = gen_group7_cold_fragments(out_dir)
    g8 = gen_group8_missing_unwind(out_dir)
    g9 = gen_group9_packed_neighbors(out_dir)

    return {
        "suite": "r4.18.5",
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
        "stale_analysis_version": STALE_ANALYSIS_VERSION,
        "groups": {
            "elf_noreturn_import_and_neighbors": g1,
            "pe_noreturn_import_and_traps": g2,
            "returning_lookalikes": g3,
            "uncertain_imports_and_ambiguous_exits": g4,
            "local_proven_noreturn_vs_mixed_and_cycles": g5,
            "tail_calls_and_unbalanced_reject": g6,
            "cold_fragments_named_and_stripped": g7,
            "missing_unwind_data": g8,
            "packed_neighbors_both_abis": g9,
            "cache_version_and_mcp_parity": {
                "fixture_file": g1["file"],
                "va": g1["caller_canary_va"],
                "call_chk_va": g1["call_chk_va"],
                "expected_schema_version": EXPECTED_SCHEMA_VERSION,
                "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
                "stale_analysis_version": STALE_ANALYSIS_VERSION,
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.5 fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote reference to {args.reference}")
    print(f"Generated R4.18.5 fixtures in {args.out_dir} ({len(ref['groups'])} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
