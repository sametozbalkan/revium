#!/usr/bin/env python3
"""Deterministic generator for R4.18.9 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r4189-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4189/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. stack_ssa_acyclic_and_diamond   — ELF64 -O0 [rbp-off] diamond & PE32+ [rsp+off] spill/reload
  2. stack_ssa_loops                 — ELF64 -O0 loop (zero-trip exit) & -O2 spill across pure call
  3. stack_ssa_fail_closed_negatives — escaped slot, overlapping partial width, dynamic indexed stack
  4. stack_canary_visible_proven     — GCC -fstack-protector (sub [rbp-8] & xor [rsp+0x18])
  5. stack_canary_negatives          — fs:[0x30], escaped canary slot, returning mismatch target
  6. simd_zero_init_and_negatives    — pxor+movdqu/movdqa zero-init + nonzero/paddd/rodata negatives
  7. biased_nopie_ro_jump_tables     — -no-pie abs64 (10..13), PIC rel32 (5..7) + writable/signed negs
  8. scalar_compiler_idioms          — setcc, cmov*, 16-bit cmp/test, comisd/comiss + negatives
  9. combined_real_world_and_tamper  — ELF64 & PE32+ combined Ready + Partial + ANALYSIS_VERSION=19
  10. cli_mcp_parity_and_separation  — prepare + live stdio MCP Ready (canary+switch) & Partial parity
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4189-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4189/reference.json")

EXPECTED_ANALYSIS_VERSION = 19
EXPECTED_SCHEMA_VERSION = 5
STALE_ANALYSIS_VERSION = 18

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
            "l": b"\x7c", "ge": b"\x7d",
            "le": b"\x7e", "g": b"\x7f",
        }
        return self._rel(ops[cc], target, 1)

    def jcc_rel32(self, cc: str, target: str | int) -> int:
        ops = {
            "e": b"\x0f\x84", "ne": b"\x0f\x85",
            "b": b"\x0f\x82", "ae": b"\x0f\x83",
            "be": b"\x0f\x86", "a": b"\x0f\x87",
            "l": b"\x0f\x8c", "ge": b"\x0f\x8d",
            "le": b"\x0f\x8e", "g": b"\x0f\x8f",
        }
        return self._rel(ops[cc], target, 4)

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x0d", target_va, 4)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x3d", target_va, 4)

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
    rodata_payload: bytes = b"",
    data_payload: bytes = b"",
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid ELF64 ET_EXEC with .rodata, .text, .data, PLT/GOT, eh_frame, symtab."""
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
    res = code_builder(text_va, plt_thunks, rodata_va, data_va)
    if len(res) == 5:
        code, entry_va, fdes, symbols, meta = res
        ro_bytes = rodata_payload
        data_bytes = data_payload
    else:
        code, entry_va, fdes, symbols, meta, ro_bytes, data_bytes = res

    if data_payload and data_bytes != data_payload:
        data_aligned = align_up(len(data_bytes), 16)

    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text + .plt exceeded {rx_span:#x}: {rx_size:#x}"

    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []
    dyn_entries: list[tuple[int, int]] = []

    if ro_bytes:
        ro_blob.extend(ro_bytes)
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_va, ro_file, len(ro_bytes), 0, 0, 16, 0))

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
    if data_bytes:
        rw_buf.extend(data_bytes)
        sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file, len(data_bytes), 0, 0, 16, 0))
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

    return bytes(buf), {
        "plt_thunks": plt_thunks,
        "plt_slots": plt_slots,
        "rodata_va": rodata_va,
        "data_va": data_va,
        "entry_va": entry_va,
        "meta": meta,
    }


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]],
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid PE32+ AMD64 binary with .text, .rdata, .data, IAT, .pdata."""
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

    rdata = bytearray()
    directories: dict[int, tuple[int, int]] = {}

    if with_pdata and pdata_vas:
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

    return bytes(buf), {"iat_slots": iat_slots, "rdata_va": rdata_va, "entry_va": entry_va, "meta": meta}


def _fn(a: Asm, name: str) -> int:
    return a.label(name)


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def gen_group1_stack_ssa_acyclic(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # -O0 diamond: push rbp; mov rbp, rsp; sub rsp, 0x10; [rbp-4]=edi; branch -> [rbp-8]; return [rbp-8]+[rbp-4]
        s = _fn(a, "elf_o0_diamond_stack_ssa")
        a.emit(b"\x55")                                     # push rbp
        a.emit(b"\x48\x89\xe5")                             # mov rbp, rsp
        a.emit(b"\x48\x83\xec\x10")                         # sub rsp, 0x10
        a.emit(b"\x89\x7d\xfc")                             # mov [rbp-4], edi
        a.emit(b"\x83\x7d\xfc\x0a")                         # cmp dword ptr [rbp-4], 10
        a.jcc_short("le", "g1_else")
        a.emit(b"\xc7\x45\xf8\x2a\x00\x00\x00")             # mov dword ptr [rbp-8], 42
        a.jmp_short("g1_join")
        a.label("g1_else")
        a.emit(b"\xc7\x45\xf8\x07\x00\x00\x00")             # mov dword ptr [rbp-8], 7
        a.label("g1_join")
        a.emit(b"\x8b\x45\xf8")                             # mov eax, [rbp-8]
        a.emit(b"\x03\x45\xfc")                             # add eax, [rbp-4]
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "elf_o0_diamond_stack_ssa", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g1_stack_ssa_acyclic.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ [rsp+off] acyclic local spill + reload + return
        s = _fn(a, "pe_rsp_acyclic_spill_reload")
        a.emit(b"\x48\x83\xec\x28")                         # sub rsp, 0x28
        a.emit(b"\x89\x4c\x24\x20")                         # mov [rsp+0x20], ecx
        a.emit(b"\x8b\x44\x24\x20")                         # mov eax, [rsp+0x20]
        a.emit(b"\x83\xc0\x05")                             # add eax, 5
        a.emit(b"\x89\x44\x24\x24")                         # mov [rsp+0x24], eax
        a.emit(b"\x8b\x44\x24\x24")                         # mov eax, [rsp+0x24]
        a.emit(b"\x48\x83\xc4\x28\xc3")                     # add rsp, 0x28; ret
        _end_fn(a, "pe_rsp_acyclic_spill_reload", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g1_stack_ssa_acyclic.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_o0_diamond_stack_ssa": {
                **elf_info["meta"]["fns"]["elf_o0_diamond_stack_ssa"],
                "expected_flow": "Ready",
                "expected_constants": [42, 7, 10],
            }
        },
        "pe_functions": {
            "pe_rsp_acyclic_spill_reload": {
                **pe_info["meta"]["fns"]["pe_rsp_acyclic_spill_reload"],
                "expected_flow": "Ready",
                "expected_constants": [5],
            }
        },
    }


def gen_group2_stack_ssa_loops(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Verified pure leaf helper for the -O2 spill-across-call loop
        s = _fn(a, "pure_step")
        a.emit(b"\x8d\x47\x01\xc3")                         # lea eax, [rdi+1]; ret
        _end_fn(a, "pure_step", s, fns)

        # -O0 loop: [rbp-4]=acc=0, [rbp-8]=i=0, [rbp-0x0c]=n=edi; while (i < n) { acc += i; i++; } return acc;
        s = _fn(a, "elf_o0_loop_stack_ssa")
        a.emit(b"\x55")                                     # push rbp
        a.emit(b"\x48\x89\xe5")                             # mov rbp, rsp
        a.emit(b"\x48\x83\xec\x10")                         # sub rsp, 0x10
        a.emit(b"\x89\x7d\xf4")                             # mov [rbp-0x0c], edi
        a.emit(b"\xc7\x45\xfc\x00\x00\x00\x00")             # mov dword ptr [rbp-4], 0
        a.emit(b"\xc7\x45\xf8\x00\x00\x00\x00")             # mov dword ptr [rbp-8], 0
        a.jmp_short("g2_o0_cond")
        a.label("g2_o0_body")
        a.emit(b"\x8b\x45\xf8")                             # mov eax, [rbp-8]
        a.emit(b"\x01\x45\xfc")                             # add [rbp-4], eax
        a.emit(b"\x83\x45\xf8\x01")                         # add dword ptr [rbp-8], 1
        a.label("g2_o0_cond")
        a.emit(b"\x8b\x45\xf8")                             # mov eax, [rbp-8]
        a.emit(b"\x3b\x45\xf4")                             # cmp eax, [rbp-0x0c]
        a.jcc_short("l", "g2_o0_body")
        a.emit(b"\x8b\x45\xfc")                             # mov eax, [rbp-4]
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "elf_o0_loop_stack_ssa", s, fns)

        # -O2 loop spilling live value into [rsp+8] across verified pure call inside loop
        s = _fn(a, "elf_o2_loop_spill_across_call")
        a.emit(b"\x48\x83\xec\x18")                         # sub rsp, 0x18
        a.emit(b"\x48\x89\x5c\x24\x10")                     # mov [rsp+0x10], rbx
        a.emit(b"\x89\xfb")                                 # mov ebx, edi (n)
        a.emit(b"\x89\x74\x24\x08")                         # mov [rsp+0x08], esi (spill acc)
        a.emit(b"\x85\xdb")                                 # test ebx, ebx
        a.jcc_short("e", "g2_o2_done")
        a.label("g2_o2_lp")
        a.emit(b"\x8b\x7c\x24\x08")                         # mov edi, [rsp+0x08]
        a.call_rel32("pure_step")
        a.emit(b"\x01\x44\x24\x08")                         # add [rsp+0x08], eax
        a.emit(b"\x83\xeb\x01")                             # sub ebx, 1
        a.jcc_short("ne", "g2_o2_lp")
        a.label("g2_o2_done")
        a.emit(b"\x8b\x44\x24\x08")                         # mov eax, [rsp+0x08]
        a.emit(b"\x48\x8b\x5c\x24\x10")                     # mov rbx, [rsp+0x10]
        a.emit(b"\x48\x83\xc4\x18\xc3")                     # add rsp, 0x18; ret
        _end_fn(a, "elf_o2_loop_spill_across_call", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[1][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g2_stack_ssa_loops.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "elf_functions": {
            "elf_o0_loop_stack_ssa": {
                **elf_info["meta"]["fns"]["elf_o0_loop_stack_ssa"],
                "expected_flow": "Ready",
                "require_back_edge": True,
                "require_phis": True,
                "require_zero_trip_exit": True,
            },
            "elf_o2_loop_spill_across_call": {
                **elf_info["meta"]["fns"]["elf_o2_loop_spill_across_call"],
                "expected_flow": "Ready",
                "require_back_edge": True,
                "require_phis": True,
                "require_zero_trip_exit": True,
            },
        },
        "elf_leaves": {
            "pure_step": elf_info["meta"]["fns"]["pure_step"],
        },
    }


def gen_group3_stack_ssa_negatives(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # (a) Escaped stack slot passed to unverified call
        s = _fn(a, "neg_escaped_stack_slot")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")         # push rbp; mov rbp, rsp; sub rsp, 0x10
        a.emit(b"\xc7\x45\xfc\x2a\x00\x00\x00")             # mov dword ptr [rbp-4], 42
        a.emit(b"\x48\x8d\x7d\xfc")                         # lea rdi, [rbp-4]
        a.call_rel32(plt["ext_helper"])
        a.emit(b"\x8b\x45\xfc")                             # mov eax, [rbp-4]
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "neg_escaped_stack_slot", s, fns)

        # (b) Partial / overlapping width write: 64-bit [rbp-8], 32-bit [rbp-4], 64-bit read [rbp-8]
        s = _fn(a, "neg_overlapping_width_write")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")         # push rbp; mov rbp, rsp; sub rsp, 0x10
        a.emit(b"\x48\x89\x7d\xf8")                         # mov [rbp-8], rdi
        a.emit(b"\x89\x75\xfc")                             # mov [rbp-4], esi
        a.emit(b"\x48\x8b\x45\xf8")                         # mov rax, [rbp-8]
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "neg_overlapping_width_write", s, fns)

        # (c) Dynamic / indexed stack access: mov eax, [rbp + rcx*4 - 0x10]
        s = _fn(a, "neg_dynamic_indexed_stack")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")         # push rbp; mov rbp, rsp; sub rsp, 0x20
        a.emit(b"\x89\x7d\xf0")                             # mov [rbp-0x10], edi
        a.emit(b"\x89\xf1")                                 # mov ecx, esi
        a.emit(b"\x8b\x44\x8d\xf0")                         # mov eax, [rbp + rcx*4 - 0x10]
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "neg_dynamic_indexed_stack", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=["ext_helper"], code_builder=elf_builder)
    elf_path = out_dir / "g3_stack_ssa_negatives.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "elf_functions": {
            "neg_escaped_stack_slot": {
                **elf_info["meta"]["fns"]["neg_escaped_stack_slot"],
                "expected_flow": "Partial",
                "forbidden_stale_const": 42,
            },
            "neg_overlapping_width_write": {
                **elf_info["meta"]["fns"]["neg_overlapping_width_write"],
                "expected_flow": "Partial",
            },
            "neg_dynamic_indexed_stack": {
                **elf_info["meta"]["fns"]["neg_dynamic_indexed_stack"],
                "expected_flow": "Partial",
            },
        },
    }


def gen_group4_stack_canary(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # (a) GCC -fstack-protector with rbp + sub fs:[0x28]
        s = _fn(a, "elf_canary_rbp_sub")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")         # push rbp; mov rbp, rsp; sub rsp, 0x20
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-8], rax
        a.emit(b"\x31\xc0")                                 # xor eax, eax
        a.emit(b"\x89\x7d\xec")                             # mov [rbp-0x14], edi
        a.emit(b"\x8b\x45\xec")                             # mov eax, [rbp-0x14]
        a.emit(b"\x83\xc0\x03")                             # add eax, 3
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-8]
        a.emit(b"\x64\x48\x2b\x14\x25\x28\x00\x00\x00")     # sub rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g4_sub_fail")
        a.emit(b"\xc9\xc3")                                 # leave; ret
        a.label("g4_sub_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "elf_canary_rbp_sub", s, fns)

        # (b) Omitted frame pointer -O2 style: rsp + xor fs:[0x28]
        s = _fn(a, "elf_canary_rsp_xor")
        a.emit(b"\x48\x83\xec\x28")                         # sub rsp, 0x28
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x44\x24\x18")                     # mov [rsp+0x18], rax
        a.emit(b"\x31\xc0")                                 # xor eax, eax
        a.emit(b"\x8d\x47\x07")                             # lea eax, [rdi+7]
        a.emit(b"\x48\x8b\x54\x24\x18")                     # mov rdx, [rsp+0x18]
        a.emit(b"\x64\x48\x33\x14\x25\x28\x00\x00\x00")     # xor rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g4_xor_fail")
        a.emit(b"\x48\x83\xc4\x28\xc3")                     # add rsp, 0x28; ret
        a.label("g4_xor_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "elf_canary_rsp_xor", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=["__stack_chk_fail"], code_builder=elf_builder)
    elf_path = out_dir / "g4_stack_canary.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "chk_fail_plt_va": elf_info["plt_thunks"]["__stack_chk_fail"],
        "elf_functions": {
            "elf_canary_rbp_sub": {
                **elf_info["meta"]["fns"]["elf_canary_rbp_sub"],
                "expected_flow": "Ready",
                "tls_offset": 0x28,
                "chk_fail_va": elf_info["plt_thunks"]["__stack_chk_fail"],
                "expected_const": 3,
            },
            "elf_canary_rsp_xor": {
                **elf_info["meta"]["fns"]["elf_canary_rsp_xor"],
                "expected_flow": "Ready",
                "tls_offset": 0x28,
                "chk_fail_va": elf_info["plt_thunks"]["__stack_chk_fail"],
                "expected_const": 7,
            },
        },
    }


def gen_group5_canary_negatives(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # (a) Unsupported TLS offset fs:[0x30]
        s = _fn(a, "neg_canary_wrong_tls_offset")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")
        a.emit(b"\x64\x48\x8b\x04\x25\x30\x00\x00\x00")     # mov rax, qword ptr fs:[0x30]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-8], rax
        a.emit(b"\x8d\x47\x01")                             # lea eax, [rdi+1]
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-8]
        a.emit(b"\x64\x48\x2b\x14\x25\x30\x00\x00\x00")     # sub rdx, qword ptr fs:[0x30]
        a.jcc_short("ne", "g5_tls_fail")
        a.emit(b"\xc9\xc3")
        a.label("g5_tls_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "neg_canary_wrong_tls_offset", s, fns)

        # (b) Escaped / clobbered canary slot before check
        s = _fn(a, "neg_canary_escaped_slot")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-8], rax
        a.emit(b"\x48\x8d\x7d\xf8")                         # lea rdi, [rbp-8] (escapes canary!)
        a.call_rel32(plt["helper"])
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-8]
        a.emit(b"\x64\x48\x33\x14\x25\x28\x00\x00\x00")     # xor rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g5_esc_fail")
        a.emit(b"\xc9\xc3")
        a.label("g5_esc_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "neg_canary_escaped_slot", s, fns)

        # (c) Non-__stack_chk_fail returning mismatch target (must NOT be hidden/collapsed)
        s = _fn(a, "neg_canary_returning_mismatch_target")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-8], rax
        a.emit(b"\x8d\x47\x02")                             # lea eax, [rdi+2]
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-8]
        a.emit(b"\x64\x48\x2b\x14\x25\x28\x00\x00\x00")     # sub rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g5_ret_mis")
        a.emit(b"\xc9\xc3")
        a.label("g5_ret_mis")
        a.call_rel32(plt["not_chk_fail"])
        a.mov_eax_imm(99)
        a.emit(b"\xc9\xc3")
        _end_fn(a, "neg_canary_returning_mismatch_target", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["__stack_chk_fail", "helper", "not_chk_fail"],
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g5_canary_negatives.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "elf_functions": {
            "neg_canary_wrong_tls_offset": {
                **elf_info["meta"]["fns"]["neg_canary_wrong_tls_offset"],
                "expected_flow": "Partial",
            },
            "neg_canary_escaped_slot": {
                **elf_info["meta"]["fns"]["neg_canary_escaped_slot"],
                "expected_flow": "Partial",
            },
            "neg_canary_returning_mismatch_target": {
                **elf_info["meta"]["fns"]["neg_canary_returning_mismatch_target"],
                "allow_partial_or_visible_mismatch": True,
                "mismatch_callee": "not_chk_fail",
                "mismatch_ret": 99,
            },
        },
    }


def gen_group6_simd_zero_init(out_dir: Path) -> dict[str, Any]:
    rodata = b"\x01\x02\x03\x04\x05\x06\x07\x08" * 4

    def elf_builder(text_va: int, _plt: dict[str, int], ro_va: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Positive 1: pxor xmm0, xmm0; movdqu [rdi], xmm0; mov eax, 1; ret
        s = _fn(a, "elf_simd_zero_struct_movdqu")
        a.emit(b"\x66\x0f\xef\xc0")                         # pxor xmm0, xmm0
        a.emit(b"\xf3\x0f\x7f\x07")                         # movdqu xmmword ptr [rdi], xmm0
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "elf_simd_zero_struct_movdqu", s, fns)

        # Positive 2: stack 16-byte zero-init via movdqa [rbp-0x10], xmm0
        s = _fn(a, "elf_simd_zero_stack_movdqa")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")         # push rbp; mov rbp, rsp; sub rsp, 0x20
        a.emit(b"\x66\x0f\xef\xc0")                         # pxor xmm0, xmm0
        a.emit(b"\x66\x0f\x7f\x45\xf0")                     # movdqa xmmword ptr [rbp-0x10], xmm0
        a.mov_eax_imm(2)
        a.emit(b"\xc9\xc3")                                 # leave; ret
        _end_fn(a, "elf_simd_zero_stack_movdqa", s, fns)

        # Negative (a): non-zero xmm0 store after addsd
        s = _fn(a, "neg_simd_nonzero_store")
        a.emit(b"\xf2\x0f\x58\xc1")                         # addsd xmm0, xmm1
        a.emit(b"\xf3\x0f\x7f\x07")                         # movdqu xmmword ptr [rdi], xmm0
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "neg_simd_nonzero_store", s, fns)

        # Negative (b): unsupported packed SIMD paddd xmm0, xmm1
        s = _fn(a, "neg_simd_paddd")
        a.emit(b"\x66\x0f\xfe\xc1")                         # paddd xmm0, xmm1
        a.emit(b"\xf3\x0f\x7f\x07")                         # movdqu xmmword ptr [rdi], xmm0
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "neg_simd_paddd", s, fns)

        # Negative (c): zero-store to RO .rodata
        s = _fn(a, "neg_simd_zero_to_rodata")
        a.emit(b"\x66\x0f\xef\xc0")                         # pxor xmm0, xmm0
        a.lea_rdi_rip(ro_va)                                # lea rdi, [rip + ro_va]
        a.emit(b"\xf3\x0f\x7f\x07")                         # movdqu xmmword ptr [rdi], xmm0
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "neg_simd_zero_to_rodata", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], rodata_payload=rodata, code_builder=elf_builder)
    elf_path = out_dir / "g6_simd_zero_init.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "rodata_va": elf_info["rodata_va"],
        "positive_functions": {
            "elf_simd_zero_struct_movdqu": elf_info["meta"]["fns"]["elf_simd_zero_struct_movdqu"],
            "elf_simd_zero_stack_movdqa": elf_info["meta"]["fns"]["elf_simd_zero_stack_movdqa"],
        },
        "negative_functions": {
            "neg_simd_nonzero_store": elf_info["meta"]["fns"]["neg_simd_nonzero_store"],
            "neg_simd_paddd": elf_info["meta"]["fns"]["neg_simd_paddd"],
            "neg_simd_zero_to_rodata": elf_info["meta"]["fns"]["neg_simd_zero_to_rodata"],
        },
    }


def _pack_rel32_table(table_va: int, targets: list[int]) -> bytes:
    return b"".join(struct.pack("<i", t - table_va) for t in targets)


def gen_group7_biased_jump_tables(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], ro_va: int, data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        ro_abs64_va = ro_va              # 4 * 8 = 32 bytes
        ro_rel32_va = ro_va + 32         # 3 * 4 = 12 bytes (+4 pad -> 48)
        ro_signed_va = ro_va + 48        # 4 * 8 = 32 bytes
        data_abs64_va = data_va          # 4 * 8 = 32 bytes

        # (a) -no-pie biased absolute 64-bit RO jump table: cases 10, 11, 12, 13
        s = _fn(a, "elf_nopie_biased_abs64_switch")
        a.emit(b"\x83\xef\x0a")                             # sub edi, 10
        a.emit(b"\x83\xff\x03")                             # cmp edi, 3
        a.jcc_short("a", "g7_a_def")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        b_abs = a.emit(b"\xff\x24\xc5" + struct.pack("<I", ro_abs64_va))  # jmp qword ptr [rax*8 + ro_abs64_va]
        t_abs: list[int] = []
        for i, val in enumerate([101, 102, 103, 104]):
            t_abs.append(a.label(f"g7_a_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        d_abs = a.label("g7_a_def")
        a.mov_eax_imm(999)
        a.emit(b"\xc3")
        _end_fn(a, "elf_nopie_biased_abs64_switch", s, fns)

        # (b) Biased PIC rel32 RO jump table: cases 5, 6, 7
        s = _fn(a, "elf_pic_biased_rel32_switch")
        a.emit(b"\x83\xef\x05")                             # sub edi, 5
        a.emit(b"\x83\xff\x02")                             # cmp edi, 2
        a.jcc_short("a", "g7_b_def")
        a.lea_rcx_rip(ro_rel32_va)                          # lea rcx, [rip + ro_rel32_va]
        a.emit(b"\x48\x63\x04\xb9")                         # movsxd rax, dword ptr [rcx + rdi*4]
        a.emit(b"\x48\x01\xc8")                             # add rax, rcx
        b_rel = a.emit(b"\xff\xe0")                         # jmp rax
        t_rel: list[int] = []
        for i, val in enumerate([501, 502, 503]):
            t_rel.append(a.label(f"g7_b_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        d_rel = a.label("g7_b_def")
        a.mov_eax_imm(888)
        a.emit(b"\xc3")
        _end_fn(a, "elf_pic_biased_rel32_switch", s, fns)

        # (c) Negative: writable .data absolute 64-bit jump table
        s = _fn(a, "neg_writable_data_abs64_jt")
        a.emit(b"\x83\xef\x0a")                             # sub edi, 10
        a.emit(b"\x83\xff\x03")                             # cmp edi, 3
        a.jcc_short("a", "g7_c_def")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.emit(b"\xff\x24\xc5" + struct.pack("<I", data_abs64_va))
        t_data: list[int] = []
        for i, val in enumerate([1, 2, 3, 4]):
            t_data.append(a.label(f"g7_c_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g7_c_def")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        _end_fn(a, "neg_writable_data_abs64_jt", s, fns)

        # (d) Negative: signed-only jg bound without unsigned bound
        s = _fn(a, "neg_signed_jg_biased_jt")
        a.emit(b"\x83\xef\x0a")                             # sub edi, 10
        a.emit(b"\x83\xff\x03")                             # cmp edi, 3
        a.jcc_short("g", "g7_d_def")                        # jg (signed!)
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.emit(b"\xff\x24\xc5" + struct.pack("<I", ro_signed_va))
        t_sig: list[int] = []
        for i, val in enumerate([11, 12, 13, 14]):
            t_sig.append(a.label(f"g7_d_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g7_d_def")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        _end_fn(a, "neg_signed_jg_biased_jt", s, fns)

        ro_bytes = (
            b"".join(struct.pack("<Q", t) for t in t_abs)
            + _pack_rel32_table(ro_rel32_va, t_rel)
            + b"\x00\x00\x00\x00"
            + b"".join(struct.pack("<Q", t) for t in t_sig)
        )
        data_bytes = b"".join(struct.pack("<Q", t) for t in t_data)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "positive_functions": {
                "elf_nopie_biased_abs64_switch": {
                    "va": fns[0][1], "size": fns[0][2],
                    "table_va": ro_abs64_va, "branch_va": b_abs, "default_va": d_abs,
                    "entry_size": 8, "case_keys": [10, 11, 12, 13],
                    "targets": t_abs, "default_ret": 999,
                },
                "elf_pic_biased_rel32_switch": {
                    "va": fns[1][1], "size": fns[1][2],
                    "table_va": ro_rel32_va, "branch_va": b_rel, "default_va": d_rel,
                    "entry_size": 4, "case_keys": [5, 6, 7],
                    "targets": t_rel, "default_ret": 888,
                },
            },
            "negative_functions": {
                "neg_writable_data_abs64_jt": {"va": fns[2][1], "size": fns[2][2]},
                "neg_signed_jg_biased_jt": {"va": fns[3][1], "size": fns[3][2]},
            },
        }
        return a.finalize(), fns[0][1], fdes, syms, meta, ro_bytes, data_bytes

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g7_biased_jump_tables.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        **elf_info["meta"],
    }


def gen_group8_scalar_idioms(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # (a1) cmp edi, esi; sete al; movzx eax, al; ret
        s = _fn(a, "elf_sete_movzx")
        a.emit(b"\x39\xf7\x0f\x94\xc0\x0f\xb6\xc0\xc3")
        _end_fn(a, "elf_sete_movzx", s, fns)

        # (a2) xor eax, eax; cmp edi, esi; setne al; ret
        s = _fn(a, "elf_xor_setne")
        a.emit(b"\x31\xc0\x39\xf7\x0f\x95\xc0\xc3")
        _end_fn(a, "elf_xor_setne", s, fns)

        # (b1) test edi, edi; mov eax, 1; mov ecx, 2; cmovns eax, ecx; ret
        s = _fn(a, "elf_cmovns")
        a.emit(b"\x85\xff\xb8\x01\x00\x00\x00\xb9\x02\x00\x00\x00\x0f\x49\xc1\xc3")
        _end_fn(a, "elf_cmovns", s, fns)

        # (b2) cmp edi, esi; mov eax, 10; mov ecx, 20; mov edx, 30; cmovg eax, ecx; cmove eax, edx; ret
        s = _fn(a, "elf_cmovg_cmove")
        a.emit(b"\x39\xf7\xb8\x0a\x00\x00\x00\xb9\x14\x00\x00\x00\xba\x1e\x00\x00\x00\x0f\x4f\xc1\x0f\x44\xc2\xc3")
        _end_fn(a, "elf_cmovg_cmove", s, fns)

        # (c1) 16-bit cmp di, 0x10; je ...; test di, di; je ...
        s = _fn(a, "elf_cmp16_test16")
        a.emit(b"\x66\x83\xff\x10")                         # cmp di, 0x10
        a.jcc_short("e", "g8_eq16")
        a.emit(b"\x66\x85\xff")                             # test di, di
        a.jcc_short("e", "g8_zero16")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("g8_eq16")
        a.mov_eax_imm(16)
        a.emit(b"\xc3")
        a.label("g8_zero16")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        _end_fn(a, "elf_cmp16_test16", s, fns)

        # (c2) comisd xmm0, xmm1; ja gt (ordered a > b; NaN falls through)
        s = _fn(a, "elf_comisd_ja")
        a.emit(b"\x66\x0f\x2f\xc1")                         # comisd xmm0, xmm1
        a.jcc_short("a", "g8_sd_gt")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        a.label("g8_sd_gt")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "elf_comisd_ja", s, fns)

        # (c3) comiss xmm0, xmm1; ja gt (ordered float a > b; NaN falls through)
        s = _fn(a, "elf_comiss_ja")
        a.emit(b"\x0f\x2f\xc1")                             # comiss xmm0, xmm1
        a.jcc_short("a", "g8_ss_gt")
        a.mov_eax_imm(0)
        a.emit(b"\xc3")
        a.label("g8_ss_gt")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "elf_comiss_ja", s, fns)

        # Negative (d): naked setne al on live eax with upper 24 bits 0x12345600
        s = _fn(a, "neg_naked_setne_live_eax")
        a.mov_eax_imm(0x12345600)
        a.emit(b"\x39\xf7")                                 # cmp edi, esi
        a.emit(b"\x0f\x95\xc0")                             # setne al
        a.emit(b"\xc3")
        _end_fn(a, "neg_naked_setne_live_eax", s, fns)

        # Negative (e): cmovg after flag-clobbering variable shift shr edi, cl
        s = _fn(a, "neg_cmov_clobbered_flags")
        a.emit(b"\x39\xf7")                                 # cmp edi, esi
        a.emit(b"\x89\xd1")                                 # mov ecx, edx
        a.emit(b"\xd3\xef")                                 # shr edi, cl (may leave flags undefined!)
        a.mov_eax_imm(1)
        a.emit(b"\xb9\x02\x00\x00\x00")                     # mov ecx, 2
        a.emit(b"\x0f\x4f\xc1")                             # cmovg eax, ecx
        a.emit(b"\xc3")
        _end_fn(a, "neg_cmov_clobbered_flags", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g8_scalar_idioms.elf"
    elf_path.write_bytes(elf_bytes)

    fns = elf_info["meta"]["fns"]
    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "positive_functions": {
            "elf_sete_movzx": fns["elf_sete_movzx"],
            "elf_xor_setne": fns["elf_xor_setne"],
            "elf_cmovns": fns["elf_cmovns"],
            "elf_cmovg_cmove": fns["elf_cmovg_cmove"],
            "elf_cmp16_test16": fns["elf_cmp16_test16"],
            "elf_comisd_ja": fns["elf_comisd_ja"],
            "elf_comiss_ja": fns["elf_comiss_ja"],
        },
        "negative_functions": {
            "neg_naked_setne_live_eax": {**fns["neg_naked_setne_live_eax"], "upper_bits_const": 0x12345600},
            "neg_cmov_clobbered_flags": fns["neg_cmov_clobbered_flags"],
        },
    }


def gen_group9_combined(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Combined ELF64: stack canary + 16-byte zero-init [rdi] + loop mem2reg + cmovg/setne
        # Disjoint stack slots: [rbp-0x08]=canary, [rbp-0x0c]=i, [rbp-0x10]=acc, [rbp-0x14]=n
        s = _fn(a, "elf_combined_real_world")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")         # push rbp; mov rbp, rsp; sub rsp, 0x20
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-0x08], rax
        a.emit(b"\x31\xc0")                                 # xor eax, eax
        a.emit(b"\x66\x0f\xef\xc0")                         # pxor xmm0, xmm0
        a.emit(b"\xf3\x0f\x7f\x07")                         # movdqu xmmword ptr [rdi], xmm0
        a.emit(b"\x89\x75\xec")                             # mov [rbp-0x14], esi (n)
        a.emit(b"\xc7\x45\xf0\x00\x00\x00\x00")             # mov dword ptr [rbp-0x10], 0 (acc)
        a.emit(b"\xc7\x45\xf4\x00\x00\x00\x00")             # mov dword ptr [rbp-0x0c], 0 (i)
        a.jmp_short("g9_cond")
        a.label("g9_body")
        a.emit(b"\x8b\x45\xf4")                             # mov eax, [rbp-0x0c]
        a.emit(b"\x83\xf8\x03")                             # cmp eax, 3
        a.emit(b"\xb9\x02\x00\x00\x00")                     # mov ecx, 2
        a.emit(b"\xba\x05\x00\x00\x00")                     # mov edx, 5
        a.emit(b"\x0f\x4f\xca")                             # cmovg ecx, edx
        a.emit(b"\x01\x4d\xf0")                             # add [rbp-0x10], ecx
        a.emit(b"\x83\x45\xf4\x01")                         # add dword ptr [rbp-0x0c], 1
        a.label("g9_cond")
        a.emit(b"\x8b\x45\xf4")                             # mov eax, [rbp-0x0c]
        a.emit(b"\x3b\x45\xec")                             # cmp eax, [rbp-0x14]
        a.jcc_short("l", "g9_body")
        a.emit(b"\x8b\x45\xf0")                             # mov eax, [rbp-0x10]
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-0x08]
        a.emit(b"\x64\x48\x33\x14\x25\x28\x00\x00\x00")     # xor rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g9_fail")
        a.emit(b"\xc9\xc3")                                 # leave; ret
        a.label("g9_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "elf_combined_real_world", s, fns)

        # Partial sibling in same binary to assert strict Ready vs. partial_pseudocode disjointness
        s = _fn(a, "elf_combined_partial_escaped")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\xc7\x45\xfc\x09\x00\x00\x00")             # mov dword ptr [rbp-4], 9
        a.emit(b"\x48\x8d\x7d\xfc")                         # lea rdi, [rbp-4]
        a.call_rel32(plt["ext_cb"])
        a.emit(b"\x8b\x45\xfc")                             # mov eax, [rbp-4]
        a.emit(b"\xc9\xc3")
        _end_fn(a, "elf_combined_partial_escaped", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["__stack_chk_fail", "ext_cb"],
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g9_combined.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ combined: [rsp+off] stack loop + comisd + cmovg
        # [rsp+0x10]=n, [rsp+0x14]=acc, [rsp+0x18]=step, [rsp+0x1c]=i
        s = _fn(a, "pe_combined_real_world")
        a.emit(b"\x48\x83\xec\x28")                         # sub rsp, 0x28
        a.emit(b"\x89\x4c\x24\x10")                         # mov [rsp+0x10], ecx (n)
        a.emit(b"\xc7\x44\x24\x14\x00\x00\x00\x00")         # mov dword ptr [rsp+0x14], 0 (acc)
        a.emit(b"\x66\x0f\x2f\xc1")                         # comisd xmm0, xmm1
        a.emit(b"\xb8\x01\x00\x00\x00")                     # mov eax, 1
        a.emit(b"\xba\x02\x00\x00\x00")                     # mov edx, 2
        a.emit(b"\x0f\x47\xc2")                             # cmova eax, edx
        a.emit(b"\x89\x44\x24\x18")                         # mov [rsp+0x18], eax (step)
        a.emit(b"\xc7\x44\x24\x1c\x00\x00\x00\x00")         # mov dword ptr [rsp+0x1c], 0 (i)
        a.jmp_short("g9_pe_cond")
        a.label("g9_pe_body")
        a.emit(b"\x8b\x44\x24\x18")                         # mov eax, [rsp+0x18]
        a.emit(b"\x01\x44\x24\x14")                         # add [rsp+0x14], eax
        a.emit(b"\x83\x44\x24\x1c\x01")                     # add dword ptr [rsp+0x1c], 1
        a.label("g9_pe_cond")
        a.emit(b"\x8b\x44\x24\x1c")                         # mov eax, [rsp+0x1c]
        a.emit(b"\x3b\x44\x24\x10")                         # cmp eax, [rsp+0x10]
        a.jcc_short("l", "g9_pe_body")
        a.emit(b"\x8b\x44\x24\x14")                         # mov eax, [rsp+0x14]
        a.emit(b"\x48\x83\xc4\x28\xc3")                     # add rsp, 0x28; ret
        _end_fn(a, "pe_combined_real_world", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g9_combined.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "analysis_version": EXPECTED_ANALYSIS_VERSION,
        "stale_analysis_version": STALE_ANALYSIS_VERSION,
        "elf_ready": elf_info["meta"]["fns"]["elf_combined_real_world"],
        "elf_partial": elf_info["meta"]["fns"]["elf_combined_partial_escaped"],
        "pe_ready": pe_info["meta"]["fns"]["pe_combined_real_world"],
    }


def gen_group10_mcp_parity(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        ro_tbl_va = ro_va

        # Ready combined: canary + [rbp-0x14] stack spill/reload + biased -no-pie abs64 switch (10..13)
        s = _fn(a, "mcp_ready_canary_mem2reg_switch")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")         # push rbp; mov rbp, rsp; sub rsp, 0x20
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")     # mov rax, qword ptr fs:[0x28]
        a.emit(b"\x48\x89\x45\xf8")                         # mov [rbp-8], rax
        a.emit(b"\x31\xc0")                                 # xor eax, eax
        a.emit(b"\x89\x7d\xec")                             # mov [rbp-0x14], edi
        a.emit(b"\x8b\x45\xec")                             # mov eax, [rbp-0x14]
        a.emit(b"\x83\xe8\x0a")                             # sub eax, 10
        a.emit(b"\x83\xf8\x03")                             # cmp eax, 3
        a.jcc_short("a", "g10_def")
        a.emit(b"\xff\x24\xc5" + struct.pack("<I", ro_tbl_va))  # jmp qword ptr [rax*8 + ro_tbl_va]
        targets: list[int] = []
        for i, val in enumerate([111, 222, 333, 444]):
            targets.append(a.label(f"g10_c{i}"))
            a.mov_eax_imm(val)
            a.jmp_short("g10_epilogue")
        a.label("g10_def")
        a.mov_eax_imm(999)
        a.label("g10_epilogue")
        a.emit(b"\x48\x8b\x55\xf8")                         # mov rdx, [rbp-8]
        a.emit(b"\x64\x48\x2b\x14\x25\x28\x00\x00\x00")     # sub rdx, qword ptr fs:[0x28]
        a.jcc_short("ne", "g10_fail")
        a.emit(b"\xc9\xc3")                                 # leave; ret
        a.label("g10_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "mcp_ready_canary_mem2reg_switch", s, fns)

        # Partial escaped-stack sibling
        s = _fn(a, "mcp_partial_escaped_stack")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\xc7\x45\xfc\x2a\x00\x00\x00")             # mov dword ptr [rbp-4], 42
        a.emit(b"\x48\x8d\x7d\xfc")                         # lea rdi, [rbp-4]
        a.call_rel32(plt["ext_helper"])
        a.emit(b"\x8b\x45\xfc")                             # mov eax, [rbp-4]
        a.emit(b"\xc9\xc3")
        _end_fn(a, "mcp_partial_escaped_stack", s, fns)

        ro_bytes = b"".join(struct.pack("<Q", t) for t in targets)
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "ready_va": fns[0][1],
            "ready_size": fns[0][2],
            "case_keys": [10, 11, 12, 13],
            "targets": targets,
            "partial_va": fns[1][1],
            "partial_size": fns[1][2],
        }
        return a.finalize(), fns[0][1], fdes, syms, meta, ro_bytes, b""

    elf_bytes, elf_info = build_elf_image(
        plt_names=["__stack_chk_fail", "ext_helper"],
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g10_mcp_parity.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "analysis_version": EXPECTED_ANALYSIS_VERSION,
        "stale_analysis_version": STALE_ANALYSIS_VERSION,
        **elf_info["meta"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.9 blind control fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    groups = {
        "stack_ssa_acyclic_and_diamond": gen_group1_stack_ssa_acyclic(args.out_dir),
        "stack_ssa_loops": gen_group2_stack_ssa_loops(args.out_dir),
        "stack_ssa_fail_closed_negatives": gen_group3_stack_ssa_negatives(args.out_dir),
        "stack_canary_visible_proven": gen_group4_stack_canary(args.out_dir),
        "stack_canary_negatives": gen_group5_canary_negatives(args.out_dir),
        "simd_zero_init_and_negatives": gen_group6_simd_zero_init(args.out_dir),
        "biased_nopie_ro_jump_tables": gen_group7_biased_jump_tables(args.out_dir),
        "scalar_compiler_idioms": gen_group8_scalar_idioms(args.out_dir),
        "combined_real_world_and_tamper": gen_group9_combined(args.out_dir),
        "cli_mcp_parity_and_separation": gen_group10_mcp_parity(args.out_dir),
    }

    if args.write_reference:
        ref = {
            "suite": "r4.18.9",
            "contract": {
                "schema_version": EXPECTED_SCHEMA_VERSION,
                "analysis_version": EXPECTED_ANALYSIS_VERSION,
                "stale_analysis_version": STALE_ANALYSIS_VERSION,
                "groups_count": len(groups),
            },
            "groups": groups,
        }
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")

    print(f"Generated R4.18.9 fixtures in {args.out_dir} ({len(groups)} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
