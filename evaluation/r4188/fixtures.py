#!/usr/bin/env python3
"""Deterministic generator for R4.18.8 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r4188-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4188/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. ro_string_literal_provenance       — ELF64 & PE32+ RO string returns and puts@plt call arg
  2. integer_lookalikes_and_negatives   — mov eax/rax <va>, unterminated RO bytes, writable .data strings
  3. global_loads_and_stores            — RO load, RW .data R/W, .bss ZeroFill R/W, RO write negative
  4. negative_field_offsets             — [rdi-0x10]/[rdi-0x8]/[rdi+0], PE [rcx-0x10], overlap conflict
  5. imported_api_signatures            — aligned strlen/puts, conflicting int arg, unknown import no-guess
  6. summary_propagation_multicall      — rdi/rcx -> rbx across 2 verified leaves + unverified barrier
  7. analyst_decisions_and_persistence  — project set-type on field:rdi:-0x8 & param:rdi + reopen + undo
  8. cli_view_mcp_parity                — combined ELF64 prepare --types + live stdio MCP + pseudocode parity
  9. tamper_cache_and_versioning        — ANALYSIS_VERSION=18, SQLite v5, stale v17 miss, data_refs spans
  10. multi_function_isolation          — ELF64 & PE32+ 5-function isolation and valid pseudocode origins
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4188-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4188/reference.json")

EXPECTED_ANALYSIS_VERSION = 18
EXPECTED_SCHEMA_VERSION = 5
STALE_ANALYSIS_VERSION = 17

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
SHT_NOBITS = 8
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
    """Deterministic x86-64 emitter with PC-relative & RIP-relative fixups."""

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

    def lea_rax_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x05", target_va, 4)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x3d", target_va, 4)

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x0d", target_va, 4)

    def mov_eax_rip(self, target_va: int) -> int:
        return self._rel(b"\x8b\x05", target_va, 4)

    def mov_rax_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8b\x05", target_va, 4)

    def mov_rip_eax(self, target_va: int) -> int:
        return self._rel(b"\x89\x05", target_va, 4)

    def mov_rip_rax(self, target_va: int) -> int:
        return self._rel(b"\x48\x89\x05", target_va, 4)

    def mov_eax_imm(self, imm: int) -> int:
        return self.emit(b"\xb8" + struct.pack("<I", imm & 0xFFFF_FFFF))

    def mov_edi_imm(self, imm: int) -> int:
        return self.emit(b"\xbf" + struct.pack("<I", imm & 0xFFFF_FFFF))

    def mov_ecx_imm(self, imm: int) -> int:
        return self.emit(b"\xb9" + struct.pack("<I", imm & 0xFFFF_FFFF))

    def mov_rax_imm64(self, imm: int) -> int:
        return self.emit(b"\x48\xb8" + struct.pack("<Q", imm & 0xFFFF_FFFF_FFFF_FFFF))

    def finalize(self) -> bytes:
        for patch, target, width, next_va in self.fixups:
            target_va = self.labels[target] if isinstance(target, str) else target
            disp = target_va - next_va
            if width == 4:
                if not (-(1 << 31) <= disp < (1 << 31)):
                    raise ValueError(f"rel32 out of range ({disp}) for {target}")
                struct.pack_into("<i", self.buf, patch, disp)
            else:
                raise ValueError(f"unsupported width {width}")
        return bytes(self.buf)


def build_elf_image(
    *,
    plt_names: list[str],
    rodata_payload: bytes = b"",
    data_payload: bytes = b"",
    bss_size: int = 0,
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid ELF64 ET_EXEC with .rodata, .text, .data, optional .bss (ZeroFill), PLT/GOT, eh_frame, symtab."""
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
    data_aligned = align_up(len(data_payload), 16) if data_payload else 0
    dynamic_va = rw_va + data_aligned
    got_plt_va = dynamic_va + 0x100 if plt_names else dynamic_va
    got_size = 8 * (3 + len(plt_names)) if plt_names else 0
    rw_file_end_va = (got_plt_va + got_size) if plt_names else (rw_va + len(data_payload))
    bss_va = align_up(rw_file_end_va, 16) if bss_size else 0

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
    code, entry_va, fdes, symbols, meta = code_builder(
        text_va, plt_thunks, rodata_va, data_va, bss_va
    )

    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text + .plt exceeded {rx_span:#x}: {rx_size:#x}"

    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []
    dyn_entries: list[tuple[int, int]] = []

    if rodata_payload:
        ro_blob.extend(rodata_payload)
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_va, ro_file, len(rodata_payload), 0, 0, 16, 0))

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
        if plt_names:
            rw_buf.extend(b"\x00" * (data_aligned - len(rw_buf)))

    if plt_names:
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        needed_rw = (got_plt_va - rw_va) + got_size
        if len(rw_buf) < needed_rw:
            rw_buf.extend(b"\x00" * (needed_rw - len(rw_buf)))
        dyn_off = dynamic_va - rw_va
        rw_buf[dyn_off : dyn_off + len(dynamic_bytes)] = dynamic_bytes
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file + dyn_off, len(dynamic_bytes), dynstr_sec_idx, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))

    rw_blob = bytes(rw_buf)
    rw_filesz = len(rw_blob)
    rw_memsz = rw_filesz
    if bss_size:
        bss_off = bss_va - rw_va
        rw_memsz = bss_off + bss_size
        sections.append((".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, bss_va, rw_file + rw_filesz, bss_size, 0, 0, 16, 0))

    if rw_blob:
        blobs.append((rw_file, rw_blob))

    cur_file = align_up((rw_file + rw_filesz) if rw_blob else (rx_file + rx_size), 16)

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
    if rw_blob or bss_size:
        phdrs.append((PT_LOAD, PF_R | PF_W, rw_file, rw_va, rw_filesz, rw_memsz, 0x1000))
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

    return bytes(buf), {
        "plt_thunks": plt_thunks,
        "plt_slots": plt_slots,
        "rodata_va": rodata_va,
        "data_va": data_va,
        "bss_va": bss_va,
        "ro_file": ro_file,
        "rw_file": rw_file,
        "entry_va": entry_va,
        "meta": meta,
    }


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]],
    rdata_prefix: bytes = b"",
    rdata_end_unterminated: bytes = b"",
    data_payload: bytes = b"",
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid PE32+ AMD64 binary with .text, .rdata (optional exact-end unterminated block), writable .data, IAT, .pdata."""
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

    data_globals_off = align_up(cur_iat_off, 16)
    data_globals_va = PE_IMAGE_BASE + data_rva + data_globals_off

    code, entry_va, pdata_vas, meta = code_builder(
        text_va, iat_slots, rdata_va, data_globals_va
    )

    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 1 page"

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

    data_sec = bytearray(cur_iat_off)
    if data_payload:
        if len(data_sec) < data_globals_off:
            data_sec.extend(b"\x00" * (data_globals_off - len(data_sec)))
        data_sec.extend(data_payload)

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

    unterm_va = 0
    if rdata_end_unterminated:
        # Place right at the exact end of a 0x200-aligned .rdata section so neither
        # VirtualSize nor SizeOfRawData contains a trailing NUL byte.
        target_end = align_up(len(rdata) + len(rdata_end_unterminated), 0x200)
        pad_len = target_end - len(rdata) - len(rdata_end_unterminated)
        rdata.extend(b"\x00" * pad_len)
        unterm_off = len(rdata)
        rdata.extend(rdata_end_unterminated)
        unterm_va = rdata_va + unterm_off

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
        "iat_slots": iat_slots,
        "rdata_va": rdata_va,
        "data_globals_va": data_globals_va,
        "unterm_va": unterm_va,
        "entry_va": entry_va,
        "meta": meta,
    }


def _fn(a: Asm, name: str) -> int:
    return a.label(name)


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def gen_group1_ro_strings(out_dir: Path) -> dict[str, Any]:
    elf_s1 = b"1.3.1\x00"
    elf_s2 = b"hello-world\x00"
    rodata = elf_s1.ljust(16, b"\x00") + elf_s2.ljust(16, b"\x00")

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, _data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "elf_ro_string_return")
        a.lea_rax_rip(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_ro_string_return", s, fns)

        s = _fn(a, "elf_ro_string_call_arg")
        a.emit(b"\x48\x83\xec\x08")         # sub rsp, 8 (SysV 16-byte align)
        a.lea_rdi_rip(ro_va + 16)
        a.call_rel32(plt["puts"])
        a.emit(b"\x48\x83\xc4\x08")         # add rsp, 8
        a.emit(b"\xc3")
        _end_fn(a, "elf_ro_string_call_arg", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["puts"],
        rodata_payload=rodata,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g1_ro_strings.elf"
    elf_path.write_bytes(elf_bytes)

    pe_s1 = b"revium-pe\x00"
    pe_rodata = pe_s1.ljust(16, b"\x00")

    def pe_builder(text_va: int, _iat: dict[str, int], rdata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_ro_string_return")
        a.lea_rax_rip(rdata_va)
        a.emit(b"\xc3")
        _end_fn(a, "pe_ro_string_return", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(
        imports=[],
        rdata_prefix=pe_rodata,
        code_builder=pe_builder,
    )
    pe_path = out_dir / "g1_ro_strings.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_ro_string_return": {
                **elf_info["meta"]["fns"]["elf_ro_string_return"],
                "expected_string": "1.3.1",
                "target_va": elf_info["rodata_va"],
                "byte_len": len(elf_s1) - 1,
                "span_len": len(elf_s1),
                "backing": "ro_file",
                "read_only": True,
                "terminated": True,
            },
            "elf_ro_string_call_arg": {
                **elf_info["meta"]["fns"]["elf_ro_string_call_arg"],
                "expected_string": "hello-world",
                "target_va": elf_info["rodata_va"] + 16,
                "byte_len": len(elf_s2) - 1,
                "span_len": len(elf_s2),
                "backing": "ro_file",
                "read_only": True,
                "terminated": True,
            },
        },
        "pe_functions": {
            "pe_ro_string_return": {
                **pe_info["meta"]["fns"]["pe_ro_string_return"],
                "expected_string": "revium-pe",
                "target_va": pe_info["rdata_va"],
                "byte_len": len(pe_s1) - 1,
                "span_len": len(pe_s1),
                "backing": "ro_file",
                "read_only": True,
                "terminated": True,
            },
        },
    }


def gen_group2_negatives(out_dir: Path) -> dict[str, Any]:
    # No eh_frame in this ELF so PT_LOAD(PF_R) ends literally on the 16 non-NUL bytes.
    elf_str = b"valid\x00"
    elf_unterm = b"UNTERM_ELF_DAT01"
    elf_rodata = elf_str.ljust(16, b"\x00") + elf_unterm
    elf_data = b"mutable\x00".ljust(16, b"\x00")

    def elf_builder(text_va: int, _plt: dict[str, int], ro_va: int, data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "elf_integer_lookalike_32")
        a.mov_eax_imm(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_integer_lookalike_32", s, fns)

        s = _fn(a, "elf_integer_lookalike_64")
        a.mov_rax_imm64(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_integer_lookalike_64", s, fns)

        s = _fn(a, "elf_unterminated_rodata")
        a.lea_rax_rip(ro_va + 16)
        a.emit(b"\xc3")
        _end_fn(a, "elf_unterminated_rodata", s, fns)

        s = _fn(a, "elf_writable_data_str")
        a.lea_rax_rip(data_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_writable_data_str", s, fns)

        code = a.finalize()
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], [], syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=[],
        rodata_payload=elf_rodata,
        data_payload=elf_data,
        code_builder=elf_builder,
        with_eh_frame=False,
        with_symtab=True,
    )
    elf_path = out_dir / "g2_negatives.elf"
    elf_path.write_bytes(elf_bytes)

    pe_unterm = b"UNTERM_PE_DATA01"
    pe_data = b"pe-mutable\x00".ljust(16, b"\x00")
    # Reserve placeholder; compute exact unterm_va via two-pass build
    pe_unterm_va_box: list[int] = [0]

    def make_pe_builder(unterm_va_target: int):
        def _builder(text_va: int, _iat: dict[str, int], _rdata_va: int, data_va: int):
            a = Asm(text_va)
            fns: list[tuple[str, int, int]] = []

            s = _fn(a, "pe_writable_and_unterminated")
            a.lea_rax_rip(data_va)
            a.lea_rcx_rip(unterm_va_target)
            a.emit(b"\x48\x01\xc8")         # add rax, rcx
            a.emit(b"\xc3")
            _end_fn(a, "pe_writable_and_unterminated", s, fns)

            code = a.finalize()
            pdata = [(va, va + sz) for _, va, sz in fns]
            return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

        return _builder

    # First pass discovers exact unterm_va
    _, probe_info = build_pe_image(
        imports=[],
        rdata_end_unterminated=pe_unterm,
        data_payload=pe_data,
        code_builder=make_pe_builder(PE_IMAGE_BASE + 0x21F0),
    )
    pe_unterm_va_box[0] = probe_info["unterm_va"]
    pe_bytes, pe_info = build_pe_image(
        imports=[],
        rdata_end_unterminated=pe_unterm,
        data_payload=pe_data,
        code_builder=make_pe_builder(pe_unterm_va_box[0]),
    )
    assert pe_info["unterm_va"] == pe_unterm_va_box[0]
    pe_path = out_dir / "g2_negatives.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_integer_lookalike_32": {
                **elf_info["meta"]["fns"]["elf_integer_lookalike_32"],
                "lookalike_va": elf_info["rodata_va"],
                "must_not_be_string": True,
            },
            "elf_integer_lookalike_64": {
                **elf_info["meta"]["fns"]["elf_integer_lookalike_64"],
                "lookalike_va": elf_info["rodata_va"],
                "must_not_be_string": True,
            },
            "elf_unterminated_rodata": {
                **elf_info["meta"]["fns"]["elf_unterminated_rodata"],
                "target_va": elf_info["rodata_va"] + 16,
                "must_not_be_ro_string": True,
                "expected_terminated": False,
            },
            "elf_writable_data_str": {
                **elf_info["meta"]["fns"]["elf_writable_data_str"],
                "target_va": elf_info["data_va"],
                "must_not_be_ro_string": True,
                "expected_read_only": False,
            },
        },
        "pe_functions": {
            "pe_writable_and_unterminated": {
                **pe_info["meta"]["fns"]["pe_writable_and_unterminated"],
                "writable_va": pe_info["data_globals_va"],
                "unterminated_va": pe_info["unterm_va"],
                "must_not_be_ro_string": True,
            },
        },
    }


def gen_group3_globals(out_dir: Path) -> dict[str, Any]:
    ro_u32_val = 0x11223344
    rw_u32_val = 0x55667788
    elf_rodata = struct.pack("<I", ro_u32_val).ljust(16, b"\x00")
    elf_data = struct.pack("<I", rw_u32_val).ljust(16, b"\x00")

    def elf_builder(text_va: int, _plt: dict[str, int], ro_va: int, data_va: int, bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "elf_ro_global_load")
        a.mov_eax_rip(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_ro_global_load", s, fns)

        s = _fn(a, "elf_rw_global_rw")
        a.mov_eax_rip(data_va)
        a.emit(b"\x83\xc0\x01")             # add eax, 1
        a.mov_rip_eax(data_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_rw_global_rw", s, fns)

        s = _fn(a, "elf_bss_global_rw")
        a.mov_rax_rip(bss_va)
        a.emit(b"\x48\x83\xc0\x01")         # add rax, 1
        a.mov_rip_rax(bss_va)
        a.emit(b"\xc3")
        _end_fn(a, "elf_bss_global_rw", s, fns)

        s = _fn(a, "neg_elf_write_to_rodata")
        a.mov_eax_imm(0x1234)
        a.mov_rip_eax(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "neg_elf_write_to_rodata", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=[],
        rodata_payload=elf_rodata,
        data_payload=elf_data,
        bss_size=32,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g3_globals.elf"
    elf_path.write_bytes(elf_bytes)

    pe_data = struct.pack("<Q", 0x0102030405060708).ljust(16, b"\x00")

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_rw_global_rw")
        a.mov_rax_rip(data_va)
        a.emit(b"\x48\x83\xc0\x01")         # add rax, 1
        a.mov_rip_rax(data_va)
        a.emit(b"\xc3")
        _end_fn(a, "pe_rw_global_rw", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(
        imports=[],
        data_payload=pe_data,
        code_builder=pe_builder,
    )
    pe_path = out_dir / "g3_globals.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_ro_global_load": {
                **elf_info["meta"]["fns"]["elf_ro_global_load"],
                "target_va": elf_info["rodata_va"],
                "backing": "ro_file",
                "read_only": True,
                "bits": 32,
                "expected_flow": "Ready",
                "expected_actions": ["read"],
            },
            "elf_rw_global_rw": {
                **elf_info["meta"]["fns"]["elf_rw_global_rw"],
                "target_va": elf_info["data_va"],
                "backing": "rw_file",
                "read_only": False,
                "bits": 32,
                "expected_flow": "Ready",
                "expected_actions": ["read", "write"],
            },
            "elf_bss_global_rw": {
                **elf_info["meta"]["fns"]["elf_bss_global_rw"],
                "target_va": elf_info["bss_va"],
                "backing": "zero_fill",
                "read_only": False,
                "bits": 64,
                "expected_flow": "Ready",
                "expected_actions": ["read", "write"],
            },
            "neg_elf_write_to_rodata": {
                **elf_info["meta"]["fns"]["neg_elf_write_to_rodata"],
                "target_va": elf_info["rodata_va"],
                "expected_flow": "Partial",
            },
        },
        "pe_functions": {
            "pe_rw_global_rw": {
                **pe_info["meta"]["fns"]["pe_rw_global_rw"],
                "target_va": pe_info["data_globals_va"],
                "backing": "rw_file",
                "read_only": False,
                "bits": 64,
                "expected_flow": "Ready",
                "expected_actions": ["read", "write"],
            },
        },
    }


def gen_group4_neg_fields(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro_va: int, _data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # [rdi-0x10] u64 read, [rdi-0x8] u32 write + cmp, [rdi+0] u32 read
        s = _fn(a, "elf_neg_field_rw_cmp")
        a.emit(b"\x48\x8b\x47\xf0")         # mov rax, [rdi-0x10]
        a.emit(b"\x89\x47\xf8")             # mov [rdi-0x8], eax
        a.emit(b"\x83\x7f\xf8\x00")         # cmp dword [rdi-0x8], 0
        a.emit(b"\x8b\x0f")                 # mov ecx, [rdi]
        a.emit(b"\x01\xc8")                 # add eax, ecx
        a.emit(b"\xc3")
        _end_fn(a, "elf_neg_field_rw_cmp", s, fns)

        # [rdi-0x8] u32 read + [rdi-0x6] u16 read -> overlapping_field conflict!
        s = _fn(a, "elf_neg_field_overlap_conflict")
        a.emit(b"\x8b\x47\xf8")             # mov eax, [rdi-0x8]
        a.emit(b"\x0f\xb7\x57\xfa")         # movzx edx, word [rdi-0x6]
        a.emit(b"\x01\xd0")                 # add eax, edx
        a.emit(b"\xc3")
        _end_fn(a, "elf_neg_field_overlap_conflict", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g4_neg_fields.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_neg_field_rw")
        a.emit(b"\x48\x8b\x01")             # mov rax, [rcx]
        a.emit(b"\x48\x89\x41\xf0")         # mov [rcx-0x10], rax
        a.emit(b"\x48\x8b\x41\xf0")         # mov rax, [rcx-0x10]
        a.emit(b"\xc3")
        _end_fn(a, "pe_neg_field_rw", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g4_neg_fields.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_neg_field_rw_cmp": {
                **elf_info["meta"]["fns"]["elf_neg_field_rw_cmp"],
                "base_register": "rdi",
                "expected_offsets": [-16, -8, 0],
            },
            "elf_neg_field_overlap_conflict": {
                **elf_info["meta"]["fns"]["elf_neg_field_overlap_conflict"],
                "base_register": "rdi",
                "expected_offsets": [-8, -6],
                "expected_conflict": "overlapping_field",
            },
        },
        "pe_functions": {
            "pe_neg_field_rw": {
                **pe_info["meta"]["fns"]["pe_neg_field_rw"],
                "base_register": "rcx",
                "expected_offsets": [-16, 0],
            },
        },
    }


def gen_group5_imports(out_dir: Path) -> dict[str, Any]:
    elf_str = b"measure-me\x00"
    elf_rodata = elf_str.ljust(16, b"\x00")

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, _data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "elf_imported_sig_aligned")
        a.emit(b"\x48\x83\xec\x08")
        a.lea_rdi_rip(ro_va)
        a.call_rel32(plt["strlen"])
        a.emit(b"\x48\x83\xc4\x08")
        a.emit(b"\xc3")
        _end_fn(a, "elf_imported_sig_aligned", s, fns)

        s = _fn(a, "elf_imported_sig_conflict")
        a.emit(b"\x48\x83\xec\x08")
        a.mov_edi_imm(42)
        a.call_rel32(plt["puts"])
        a.emit(b"\x48\x83\xc4\x08")
        a.emit(b"\xc3")
        _end_fn(a, "elf_imported_sig_conflict", s, fns)

        s = _fn(a, "elf_unknown_import_no_guess")
        a.emit(b"\x48\x83\xec\x08")
        a.mov_edi_imm(5)
        a.call_rel32(plt["custom_ext_fn"])
        a.emit(b"\x48\x83\xc4\x08")
        a.emit(b"\xc3")
        _end_fn(a, "elf_unknown_import_no_guess", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["strlen", "puts", "custom_ext_fn"],
        rodata_payload=elf_rodata,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g5_imports.elf"
    elf_path.write_bytes(elf_bytes)

    pe_str = b"pe-hello\x00"
    pe_rodata = pe_str.ljust(16, b"\x00")

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_imported_sig_aligned")
        a.emit(b"\x48\x83\xec\x28")
        a.lea_rcx_rip(rdata_va)
        a.call_rip_mem(iat["puts"])
        a.emit(b"\x48\x83\xc4\x28")
        a.emit(b"\xc3")
        _end_fn(a, "pe_imported_sig_aligned", s, fns)

        s = _fn(a, "pe_imported_sig_conflict")
        a.emit(b"\x48\x83\xec\x28")
        a.mov_ecx_imm(7)
        a.call_rip_mem(iat["puts"])
        a.emit(b"\x48\x83\xc4\x28")
        a.emit(b"\xc3")
        _end_fn(a, "pe_imported_sig_conflict", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(
        imports=[("msvcrt.dll", ["puts"])],
        rdata_prefix=pe_rodata,
        code_builder=pe_builder,
    )
    pe_path = out_dir / "g5_imports.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_imported_sig_aligned": {
                **elf_info["meta"]["fns"]["elf_imported_sig_aligned"],
                "import_name": "strlen",
                "expect_conflict": False,
            },
            "elf_imported_sig_conflict": {
                **elf_info["meta"]["fns"]["elf_imported_sig_conflict"],
                "import_name": "puts",
                "expect_conflict": True,
                "conflict_kind": "imported_vs_observed_mismatch",
                "observed_int": 42,
            },
            "elf_unknown_import_no_guess": {
                **elf_info["meta"]["fns"]["elf_unknown_import_no_guess"],
                "import_name": "custom_ext_fn",
                "must_not_emit_signature": True,
            },
        },
        "pe_functions": {
            "pe_imported_sig_aligned": {
                **pe_info["meta"]["fns"]["pe_imported_sig_aligned"],
                "import_name": "puts",
                "expect_conflict": False,
            },
            "pe_imported_sig_conflict": {
                **pe_info["meta"]["fns"]["pe_imported_sig_conflict"],
                "import_name": "puts",
                "expect_conflict": True,
                "conflict_kind": "imported_vs_observed_mismatch",
                "observed_int": 7,
            },
        },
    }


def gen_group6_summary_types(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro_va: int, _data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "elf_leaf_read_u32")
        a.emit(b"\x8b\x07\xc3")             # mov eax, [rdi]; ret
        _end_fn(a, "elf_leaf_read_u32", s, fns)

        s = _fn(a, "elf_leaf_read_u64")
        a.emit(b"\x48\x8b\x47\x08\xc3")     # mov rax, [rdi+8]; ret
        _end_fn(a, "elf_leaf_read_u64", s, fns)

        s = _fn(a, "opaque_callee")
        a.emit(b"\x0f\xa2")                 # cpuid (unverified barrier)
        a.emit(b"\x8b\x47\x20")             # mov eax, [rdi+0x20]
        a.emit(b"\xc3")
        _end_fn(a, "opaque_callee", s, fns)

        s = _fn(a, "elf_multicall_summary_type")
        a.emit(b"\x48\x83\xec\x18")         # sub rsp, 0x18
        a.emit(b"\x48\x89\x5c\x24\x08")     # mov [rsp+0x08], rbx
        a.emit(b"\x4c\x89\x64\x24\x10")     # mov [rsp+0x10], r12
        a.emit(b"\x48\x89\xfb")             # mov rbx, rdi
        a.call_rel32("elf_leaf_read_u32")
        a.emit(b"\x41\x89\xc4")             # mov r12d, eax
        a.emit(b"\x48\x89\xdf")             # mov rdi, rbx
        a.call_rel32("elf_leaf_read_u64")
        a.emit(b"\x44\x01\xe0")             # add eax, r12d
        a.emit(b"\x41\x89\xc4")             # mov r12d, eax
        a.emit(b"\x8b\x43\x10")             # mov eax, [rbx+0x10]
        a.emit(b"\x44\x01\xe0")             # add eax, r12d
        a.emit(b"\x48\x8b\x5c\x24\x08")     # mov rbx, [rsp+0x08]
        a.emit(b"\x4c\x8b\x64\x24\x10")     # mov r12, [rsp+0x10]
        a.emit(b"\x48\x83\xc4\x18")         # add rsp, 0x18
        a.emit(b"\xc3")
        _end_fn(a, "elf_multicall_summary_type", s, fns)

        s = _fn(a, "neg_elf_unverified_call_barrier")
        a.emit(b"\x48\x83\xec\x18")         # sub rsp, 0x18
        a.emit(b"\x48\x89\x5c\x24\x08")     # mov [rsp+0x08], rbx
        a.emit(b"\x48\x89\xfb")             # mov rbx, rdi
        a.call_rel32("opaque_callee")
        a.emit(b"\x8b\x43\x10")             # mov eax, [rbx+0x10]
        a.emit(b"\x48\x8b\x5c\x24\x08")     # mov rbx, [rsp+0x08]
        a.emit(b"\x48\x83\xc4\x18")         # add rsp, 0x18
        a.emit(b"\xc3")
        _end_fn(a, "neg_elf_unverified_call_barrier", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[3][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g6_summary_types.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_leaf_read_u32")
        a.emit(b"\x8b\x01\xc3")             # mov eax, [rcx]; ret
        _end_fn(a, "pe_leaf_read_u32", s, fns)

        s = _fn(a, "pe_leaf_read_u64")
        a.emit(b"\x48\x8b\x41\x08\xc3")     # mov rax, [rcx+8]; ret
        _end_fn(a, "pe_leaf_read_u64", s, fns)

        s = _fn(a, "pe_multicall_summary_type")
        a.emit(b"\x48\x83\xec\x38")         # sub rsp, 0x38
        a.emit(b"\x48\x89\x5c\x24\x28")     # mov [rsp+0x28], rbx
        a.emit(b"\x4c\x89\x64\x24\x30")     # mov [rsp+0x30], r12
        a.emit(b"\x48\x89\xcb")             # mov rbx, rcx
        a.call_rel32("pe_leaf_read_u32")
        a.emit(b"\x41\x89\xc4")             # mov r12d, eax
        a.emit(b"\x48\x89\xd9")             # mov rcx, rbx
        a.call_rel32("pe_leaf_read_u64")
        a.emit(b"\x44\x01\xe0")             # add eax, r12d
        a.emit(b"\x41\x89\xc4")             # mov r12d, eax
        a.emit(b"\x8b\x43\x10")             # mov eax, [rbx+0x10]
        a.emit(b"\x44\x01\xe0")             # add eax, r12d
        a.emit(b"\x48\x8b\x5c\x24\x28")     # mov rbx, [rsp+0x28]
        a.emit(b"\x4c\x8b\x64\x24\x30")     # mov r12, [rsp+0x30]
        a.emit(b"\x48\x83\xc4\x38")         # add rsp, 0x38
        a.emit(b"\xc3")
        _end_fn(a, "pe_multicall_summary_type", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[2][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g6_summary_types.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_multicall_summary_type": {
                **elf_info["meta"]["fns"]["elf_multicall_summary_type"],
                "base_register": "rdi",
                "expected_fields": {
                    "0": {"provenance": "summary", "bits": 32},
                    "8": {"provenance": "summary", "bits": 64},
                    "16": {"provenance": "observed", "bits": 32},
                },
                "max_iterations": 3,
            },
            "neg_elf_unverified_call_barrier": {
                **elf_info["meta"]["fns"]["neg_elf_unverified_call_barrier"],
                "base_register": "rdi",
                "forbidden_propagated_offset": 32,
            },
        },
        "pe_functions": {
            "pe_multicall_summary_type": {
                **pe_info["meta"]["fns"]["pe_multicall_summary_type"],
                "base_register": "rcx",
                "expected_fields": {
                    "0": {"provenance": "summary", "bits": 32},
                    "8": {"provenance": "summary", "bits": 64},
                    "16": {"provenance": "observed", "bits": 32},
                },
                "max_iterations": 3,
            },
        },
    }


def gen_group8_combined_mcp(out_dir: Path) -> dict[str, Any]:
    s_mcp = b"mcp-str\x00"
    elf_rodata = s_mcp.ljust(16, b"\x00")
    elf_data = struct.pack("<I", 0xCAFEBABE).ljust(16, b"\x00")

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Combined root for prepare --types: RO string, RW global, negative field -0x8, puts conflict
        s = _fn(a, "g8_combined_types")
        a.emit(b"\x48\x83\xec\x18")
        a.emit(b"\x48\x89\x5c\x24\x08")
        a.emit(b"\x48\x89\xfb")             # mov rbx, rdi
        a.emit(b"\x8b\x43\xf8")             # mov eax, [rbx-0x8]
        a.mov_eax_rip(data_va)              # read RW global
        a.emit(b"\x83\xc0\x01")
        a.mov_rip_eax(data_va)              # write RW global
        a.lea_rax_rip(ro_va)                # RO string ref
        a.mov_edi_imm(99)                   # int arg to puts -> conflict!
        a.call_rel32(plt["puts"])
        a.emit(b"\x8b\x43\xf8")             # mov eax, [rbx-0x8]
        a.emit(b"\x48\x8b\x5c\x24\x08")
        a.emit(b"\x48\x83\xc4\x18")
        a.emit(b"\xc3")
        _end_fn(a, "g8_combined_types", s, fns)

        # Clean Ready function for byte-for-byte CLI <-> MCP pseudocode parity
        s = _fn(a, "g8_ready_pseudocode")
        a.emit(b"\x48\x8b\x47\xf0")         # mov rax, [rdi-0x10]
        a.emit(b"\x8b\x4f\xf8")             # mov ecx, [rdi-0x8]
        a.emit(b"\x01\xc8")                 # add eax, ecx
        a.emit(b"\xc3")
        _end_fn(a, "g8_ready_pseudocode", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["puts"],
        rodata_payload=elf_rodata,
        data_payload=elf_data,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g8_combined_mcp.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "file": elf_path.name,
        "sha256": sha256_bytes(elf_bytes),
        "types_va": elf_info["meta"]["fns"]["g8_combined_types"]["va"],
        "ready_va": elf_info["meta"]["fns"]["g8_ready_pseudocode"]["va"],
        "ro_string_va": elf_info["rodata_va"],
        "ro_string": "mcp-str",
        "rw_global_va": elf_info["data_va"],
        "expected_record_kinds": [
            "type_string",
            "type_global",
            "type_field",
            "imported_sig",
            "type_conflict",
        ],
    }


def gen_group10_multi(out_dir: Path) -> dict[str, Any]:
    s_iso = b"iso-ok\x00"
    elf_rodata = s_iso.ljust(16, b"\x00")
    elf_data = struct.pack("<I", 0x2468ACE0).ljust(16, b"\x00")

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, data_va: int, _bss_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "iso_ro_string")
        a.lea_rax_rip(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "iso_ro_string", s, fns)

        s = _fn(a, "iso_integer_lookalike")
        a.mov_eax_imm(ro_va)
        a.emit(b"\xc3")
        _end_fn(a, "iso_integer_lookalike", s, fns)

        s = _fn(a, "iso_rw_global")
        a.mov_eax_rip(data_va)
        a.emit(b"\x83\xc0\x02")
        a.mov_rip_eax(data_va)
        a.emit(b"\xc3")
        _end_fn(a, "iso_rw_global", s, fns)

        s = _fn(a, "iso_neg_field")
        a.emit(b"\x8b\x47\xf8")             # mov eax, [rdi-0x8]
        a.emit(b"\xc3")
        _end_fn(a, "iso_neg_field", s, fns)

        s = _fn(a, "iso_puts_call")
        a.emit(b"\x48\x83\xec\x08")
        a.lea_rdi_rip(ro_va)
        a.call_rel32(plt["puts"])
        a.emit(b"\x48\x83\xc4\x08")
        a.emit(b"\xc3")
        _end_fn(a, "iso_puts_call", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(nm, va, sz, STB_GLOBAL) for nm, va, sz in fns]
        return code, fns[0][1], fdes, syms, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["puts"],
        rodata_payload=elf_rodata,
        data_payload=elf_data,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g10_multi.elf"
    elf_path.write_bytes(elf_bytes)

    pe_ro = b"pe-iso\x00".ljust(16, b"\x00")
    pe_data = struct.pack("<Q", 0x1111222233334444).ljust(16, b"\x00")

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_iso_ro_string")
        a.lea_rax_rip(rdata_va)
        a.emit(b"\xc3")
        _end_fn(a, "pe_iso_ro_string", s, fns)

        s = _fn(a, "pe_iso_integer_lookalike")
        a.mov_eax_imm(rdata_va & 0xFFFF_FFFF)
        a.emit(b"\xc3")
        _end_fn(a, "pe_iso_integer_lookalike", s, fns)

        s = _fn(a, "pe_iso_rw_global")
        a.mov_rax_rip(data_va)
        a.emit(b"\x48\x83\xc0\x02")
        a.mov_rip_rax(data_va)
        a.emit(b"\xc3")
        _end_fn(a, "pe_iso_rw_global", s, fns)

        s = _fn(a, "pe_iso_neg_field")
        a.emit(b"\x8b\x41\xf8")             # mov eax, [rcx-0x8]
        a.emit(b"\xc3")
        _end_fn(a, "pe_iso_neg_field", s, fns)

        s = _fn(a, "pe_iso_puts_call")
        a.emit(b"\x48\x83\xec\x28")
        a.lea_rcx_rip(rdata_va)
        a.call_rip_mem(iat["puts"])
        a.emit(b"\x48\x83\xc4\x28")
        a.emit(b"\xc3")
        _end_fn(a, "pe_iso_puts_call", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        return code, fns[0][1], pdata, {"fns": {nm: {"va": va, "size": sz} for nm, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(
        imports=[("msvcrt.dll", ["puts"])],
        rdata_prefix=pe_ro,
        data_payload=pe_data,
        code_builder=pe_builder,
    )
    pe_path = out_dir / "g10_multi.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": elf_info["meta"]["fns"],
        "elf_ro_string_va": elf_info["rodata_va"],
        "elf_rw_global_va": elf_info["data_va"],
        "pe_functions": pe_info["meta"]["fns"],
        "pe_ro_string_va": pe_info["rdata_va"],
        "pe_rw_global_va": pe_info["data_globals_va"],
    }


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_group1_ro_strings(out_dir)
    g2 = gen_group2_negatives(out_dir)
    g3 = gen_group3_globals(out_dir)
    g4 = gen_group4_neg_fields(out_dir)
    g5 = gen_group5_imports(out_dir)
    g6 = gen_group6_summary_types(out_dir)
    g8 = gen_group8_combined_mcp(out_dir)
    g10 = gen_group10_multi(out_dir)

    return {
        "suite": "r4.18.8",
        "contract": {
            "schema_version": EXPECTED_SCHEMA_VERSION,
            "analysis_version": EXPECTED_ANALYSIS_VERSION,
            "stale_analysis_version": STALE_ANALYSIS_VERSION,
            "data_ref_kinds": ["ro_string", "ro_data", "rw_global", "bss_global"],
            "data_ref_backings": ["ro_file", "rw_file", "zero_fill"],
            "data_ref_accesses": ["address", "read", "write"],
            "field_provenances": ["observed", "summary"],
            "view_type_record_kinds": [
                "type_string",
                "type_global",
                "imported_sig",
                "type_field",
                "type_conflict",
            ],
            "max_summary_iterations": 3,
        },
        "groups": {
            "ro_string_literal_provenance": g1,
            "integer_lookalikes_and_negatives": g2,
            "global_loads_and_stores": g3,
            "negative_field_offsets": g4,
            "imported_api_signatures": g5,
            "summary_propagation_multicall": g6,
            "analyst_decisions_and_persistence": {
                "fixture_file": g4["elf_file"],
                "va": g4["elf_functions"]["elf_neg_field_rw_cmp"]["va"],
                "field_target": "field:rdi:-0x8",
                "field_spec": "int32_t refcount",
                "field_name": "refcount",
                "param_target": "param:rdi",
                "param_spec": "struct node_body *",
            },
            "cli_view_mcp_parity": g8,
            "tamper_cache_and_versioning": {
                "fixture_file": g1["elf_file"],
                "va": g1["elf_functions"]["elf_ro_string_return"]["va"],
                "global_fixture_file": g3["elf_file"],
                "global_va": g3["elf_functions"]["elf_bss_global_rw"]["va"],
                "expected_schema_version": EXPECTED_SCHEMA_VERSION,
                "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
                "stale_analysis_version": STALE_ANALYSIS_VERSION,
            },
            "multi_function_isolation": g10,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.8 blind control fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true")
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")
    print(f"Generated R4.18.8 fixtures in {args.out_dir} ({len(ref['groups'])} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
