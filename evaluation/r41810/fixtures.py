#!/usr/bin/env python3
"""Deterministic generator for R4.18.10 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r41810-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r41810/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. compound_and_short_circuit        — && folding (ELF64 + PE32+) + side-effect negative guard
  2. compound_or_and_nan_safety        — || folding (ELF64 + PE32+) + IEEE-754 NaN safety guard
  3. canonical_loop_structuring        — for / while / do-while / mem2reg loop (ELF64 + PE32+)
  4. temp_copy_cast_simplification     — temp/copy/cast cleanup + raw --ssa immutability (ELF64)
  5. clean_switch_and_ifelse           — switch + if-else-if without spurious gotos (ELF64 + PE32+)
  6. valid_c99_emission                — --c-valid on arith/loop/struct/rodata/switch/FP/canary
  7. callees_phis_and_overlay_sanitize — direct callee, mem2reg phi, AnalystOverlay C99 sanitization
  8. c_valid_fail_closed_negatives     — Partial fail-closed (opaque/indirect/RO-write/escaped stack)
  9. span_provenance_and_determinism   — 100% instruction span provenance + byte-for-byte determinism
  10. mcp_parity_and_version_gate      — prepare --c-valid + live stdio MCP + ANALYSIS_VERSION >= 20
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r41810-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r41810/reference.json")

MIN_ANALYSIS_VERSION = 20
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


def u32(val: int) -> int:
    return val & 0xFFFF_FFFF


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

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x0d", target_va, 4)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x3d", target_va, 4)

    def mov_eax_rip(self, target_va: int) -> int:
        return self._rel(b"\x8b\x05", target_va, 4)

    def mov_eax_imm(self, imm: int) -> int:
        return self.emit(b"\xb8" + struct.pack("<I", u32(imm)))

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


def _pack_rel32_table(table_va: int, targets: list[int]) -> bytes:
    return b"".join(struct.pack("<i", t - table_va) for t in targets)


# ---------------------------------------------------------------------------
# Control groups 1..10
# ---------------------------------------------------------------------------

def gen_group1_compound_and(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # if (edi > 0 && esi < 10) return edi + esi; return 0;
        s = _fn(a, "elf_and_two_guards")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("le", "g1_a_ret0")
        a.emit(b"\x83\xfe\x0a")             # cmp esi, 10
        a.jcc_short("ge", "g1_a_ret0")
        a.emit(b"\x89\xf8")                 # mov eax, edi
        a.emit(b"\x01\xf0")                 # add eax, esi
        a.emit(b"\xc3")
        a.label("g1_a_ret0")
        a.emit(b"\x31\xc0\xc3")             # xor eax, eax; ret
        _end_fn(a, "elf_and_two_guards", s, fns)

        # if (edi > 0 && esi > 0 && edx < 100) return 42; return 0;
        s = _fn(a, "elf_and_three_guards")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("le", "g1_b_ret0")
        a.emit(b"\x85\xf6")                 # test esi, esi
        a.jcc_short("le", "g1_b_ret0")
        a.emit(b"\x83\xfa\x64")             # cmp edx, 100
        a.jcc_short("ge", "g1_b_ret0")
        a.mov_eax_imm(42)
        a.emit(b"\xc3")
        a.label("g1_b_ret0")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "elf_and_three_guards", s, fns)

        # Negative side-effect guard: MUST NOT fold across [rdx] store!
        # if (edi > 0) { *rdx = 77; if (esi < 10) return 1; } return 0;
        s = _fn(a, "elf_and_side_effect_no_fold")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("le", "g1_se_ret0")
        a.emit(b"\xc7\x02\x4d\x00\x00\x00") # mov dword ptr [rdx], 77
        a.emit(b"\x83\xfe\x0a")             # cmp esi, 10
        a.jcc_short("ge", "g1_se_ret0")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("g1_se_ret0")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "elf_and_side_effect_no_fold", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g1_compound_and.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # if (ecx > 0 && edx < 10) return ecx + edx; return 0;
        s = _fn(a, "pe_and_two_guards")
        a.emit(b"\x85\xc9")                 # test ecx, ecx
        a.jcc_short("le", "g1_pe_ret0")
        a.emit(b"\x83\xfa\x0a")             # cmp edx, 10
        a.jcc_short("ge", "g1_pe_ret0")
        a.emit(b"\x89\xc8")                 # mov eax, ecx
        a.emit(b"\x01\xd0")                 # add eax, edx
        a.emit(b"\xc3")
        a.label("g1_pe_ret0")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "pe_and_two_guards", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g1_compound_and.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_and_two_guards": {
                **elf_info["meta"]["fns"]["elf_and_two_guards"],
                "expected_flow": "Ready",
                "require_and_fold": True,
                "c_harness": "int2",
                "vectors": [
                    {"args": [5, 3], "expected": 8},
                    {"args": [0, 3], "expected": 0},
                    {"args": [u32(-2), 3], "expected": 0},
                    {"args": [5, 10], "expected": 0},
                    {"args": [1, 9], "expected": 10},
                ],
            },
            "elf_and_three_guards": {
                **elf_info["meta"]["fns"]["elf_and_three_guards"],
                "expected_flow": "Ready",
                "require_and_fold": True,
                "c_harness": "int3",
                "vectors": [
                    {"args": [1, 2, 50], "expected": 42},
                    {"args": [0, 2, 50], "expected": 0},
                    {"args": [1, u32(-1), 50], "expected": 0},
                    {"args": [1, 2, 100], "expected": 0},
                ],
            },
            "elf_and_side_effect_no_fold": {
                **elf_info["meta"]["fns"]["elf_and_side_effect_no_fold"],
                "expected_flow": "Ready",
                "forbid_fold_across_store_const": 77,
                "c_harness": "int2_ptr_out",
                "vectors": [
                    {"args": [5, 3], "init_mem": 0, "expected": 1, "expected_mem": 77},
                    {"args": [5, 20], "init_mem": 0, "expected": 0, "expected_mem": 77},
                    {"args": [u32(-1), 3], "init_mem": 0, "expected": 0, "expected_mem": 0},
                ],
            },
        },
        "pe_functions": {
            "pe_and_two_guards": {
                **pe_info["meta"]["fns"]["pe_and_two_guards"],
                "expected_flow": "Ready",
                "require_and_fold": True,
                "c_harness": "int2",
                "vectors": [
                    {"args": [5, 3], "expected": 8},
                    {"args": [u32(-1), 3], "expected": 0},
                    {"args": [5, 10], "expected": 0},
                    {"args": [2, 8], "expected": 10},
                ],
            },
        },
    }


def gen_group2_compound_or_nan(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # if (edi == 0 || esi == 0) return 10; return edi + esi;
        s = _fn(a, "elf_or_two_guards")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("e", "g2_a_ret10")
        a.emit(b"\x85\xf6")                 # test esi, esi
        a.jcc_short("e", "g2_a_ret10")
        a.emit(b"\x89\xf8")                 # mov eax, edi
        a.emit(b"\x01\xf0")                 # add eax, esi
        a.emit(b"\xc3")
        a.label("g2_a_ret10")
        a.mov_eax_imm(10)
        a.emit(b"\xc3")
        _end_fn(a, "elf_or_two_guards", s, fns)

        # IEEE-754 ordered >: ucomisd xmm0, xmm1; ja ret1; return 0 (NaN -> 0!)
        s = _fn(a, "elf_fp_ucomisd_ja_nan")
        a.emit(b"\x66\x0f\x2e\xc1")         # ucomisd xmm0, xmm1
        a.jcc_short("a", "g2_fp_gt")
        a.emit(b"\x31\xc0\xc3")
        a.label("g2_fp_gt")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "elf_fp_ucomisd_ja_nan", s, fns)

        # IEEE-754 negated unordered: comisd xmm0, xmm1; jbe ret0; return 1 (NaN -> 0!)
        # !(a > b) MUST NOT be rewritten to (a <= b)!
        s = _fn(a, "elf_fp_comisd_jbe_nan")
        a.emit(b"\x66\x0f\x2f\xc1")         # comisd xmm0, xmm1
        a.jcc_short("be", "g2_fp_notgt")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("g2_fp_notgt")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "elf_fp_comisd_jbe_nan", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g2_compound_or_nan.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # if (ecx == 0 || edx == 0) return 10; return ecx + edx;
        s = _fn(a, "pe_or_two_guards")
        a.emit(b"\x85\xc9")                 # test ecx, ecx
        a.jcc_short("e", "g2_pe_ret10")
        a.emit(b"\x85\xd2")                 # test edx, edx
        a.jcc_short("e", "g2_pe_ret10")
        a.emit(b"\x89\xc8")                 # mov eax, ecx
        a.emit(b"\x01\xd0")                 # add eax, edx
        a.emit(b"\xc3")
        a.label("g2_pe_ret10")
        a.mov_eax_imm(10)
        a.emit(b"\xc3")
        _end_fn(a, "pe_or_two_guards", s, fns)

        # PE32+ IEEE-754 comisd xmm0, xmm1; jbe ret0; return 1 (NaN -> 0)
        s = _fn(a, "pe_fp_comisd_jbe_nan")
        a.emit(b"\x66\x0f\x2f\xc1")
        a.jcc_short("be", "g2_pe_notgt")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("g2_pe_notgt")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "pe_fp_comisd_jbe_nan", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g2_compound_or_nan.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_or_two_guards": {
                **elf_info["meta"]["fns"]["elf_or_two_guards"],
                "expected_flow": "Ready",
                "require_or_fold": True,
                "c_harness": "int2",
                "vectors": [
                    {"args": [0, 5], "expected": 10},
                    {"args": [5, 0], "expected": 10},
                    {"args": [0, 0], "expected": 10},
                    {"args": [3, 4], "expected": 7},
                ],
            },
            "elf_fp_ucomisd_ja_nan": {
                **elf_info["meta"]["fns"]["elf_fp_ucomisd_ja_nan"],
                "expected_flow": "Ready",
                "nan_safety": "ordered_gt",
                "c_harness": "fp2_u32",
                "vectors": [
                    {"args": ["2.5", "1.0"], "expected": 1},
                    {"args": ["1.0", "2.5"], "expected": 0},
                    {"args": ["1.0", "1.0"], "expected": 0},
                    {"args": ["NAN", "1.0"], "expected": 0},
                    {"args": ["1.0", "NAN"], "expected": 0},
                ],
            },
            "elf_fp_comisd_jbe_nan": {
                **elf_info["meta"]["fns"]["elf_fp_comisd_jbe_nan"],
                "expected_flow": "Ready",
                "nan_safety": "negated_ordered_gt",
                "c_harness": "fp2_u32",
                "vectors": [
                    {"args": ["2.5", "1.0"], "expected": 1},
                    {"args": ["1.0", "2.5"], "expected": 0},
                    {"args": ["1.0", "1.0"], "expected": 0},
                    {"args": ["NAN", "1.0"], "expected": 0},
                    {"args": ["1.0", "NAN"], "expected": 0},
                ],
            },
        },
        "pe_functions": {
            "pe_or_two_guards": {
                **pe_info["meta"]["fns"]["pe_or_two_guards"],
                "expected_flow": "Ready",
                "require_or_fold": True,
                "c_harness": "int2",
                "vectors": [
                    {"args": [0, 5], "expected": 10},
                    {"args": [5, 0], "expected": 10},
                    {"args": [3, 4], "expected": 7},
                ],
            },
            "pe_fp_comisd_jbe_nan": {
                **pe_info["meta"]["fns"]["pe_fp_comisd_jbe_nan"],
                "expected_flow": "Ready",
                "nan_safety": "negated_ordered_gt",
                "c_harness": "fp2_u32",
                "vectors": [
                    {"args": ["2.5", "1.0"], "expected": 1},
                    {"args": ["NAN", "1.0"], "expected": 0},
                    {"args": ["1.0", "NAN"], "expected": 0},
                ],
            },
        },
    }


def gen_group3_canonical_loops(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Canonical register counted for-loop: acc=0; for (i=0; i<n; i+=1) acc += i; return acc;
        s = _fn(a, "elf_for_counted_sum")
        a.emit(b"\x31\xc0")                 # xor eax, eax (acc)
        a.emit(b"\x31\xc9")                 # xor ecx, ecx (i)
        a.jmp_short("g3_for_cond")
        a.label("g3_for_body")
        a.emit(b"\x01\xc8")                 # add eax, ecx
        a.emit(b"\x83\xc1\x01")             # add ecx, 1
        a.label("g3_for_cond")
        a.emit(b"\x39\xf9")                 # cmp ecx, edi
        a.jcc_short("l", "g3_for_body")
        a.emit(b"\xc3")
        _end_fn(a, "elf_for_counted_sum", s, fns)

        # -O0 [rbp-off] mem2reg counted for-loop
        s = _fn(a, "elf_for_mem2reg_sum")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\x89\x7d\xf4")             # [rbp-0x0c] = n
        a.emit(b"\xc7\x45\xfc\x00\x00\x00\x00")  # [rbp-4] = acc = 0
        a.emit(b"\xc7\x45\xf8\x00\x00\x00\x00")  # [rbp-8] = i = 0
        a.jmp_short("g3_m2r_cond")
        a.label("g3_m2r_body")
        a.emit(b"\x8b\x45\xf8")             # eax = i
        a.emit(b"\x01\x45\xfc")             # acc += i
        a.emit(b"\x83\x45\xf8\x01")         # i += 1
        a.label("g3_m2r_cond")
        a.emit(b"\x8b\x45\xf8")
        a.emit(b"\x3b\x45\xf4")             # cmp i, n
        a.jcc_short("l", "g3_m2r_body")
        a.emit(b"\x8b\x45\xfc\xc9\xc3")
        _end_fn(a, "elf_for_mem2reg_sum", s, fns)

        # Pre-test while loop: acc=0; while (n > 0) { acc += n; n -= 2; } return acc;
        s = _fn(a, "elf_while_pretest")
        a.emit(b"\x31\xc0")                 # xor eax, eax (acc)
        a.jmp_short("g3_wh_cond")
        a.label("g3_wh_body")
        a.emit(b"\x01\xf8")                 # add eax, edi
        a.emit(b"\x83\xef\x02")             # sub edi, 2
        a.label("g3_wh_cond")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("g", "g3_wh_body")
        a.emit(b"\xc3")
        _end_fn(a, "elf_while_pretest", s, fns)

        # Post-test do-while loop: acc=0; do { acc += 1; n -= 1; } while (n > 0); return acc;
        s = _fn(a, "elf_dowhile_posttest")
        a.emit(b"\x31\xc0")                 # xor eax, eax (acc)
        a.label("g3_dw_body")
        a.emit(b"\x83\xc0\x01")             # add eax, 1
        a.emit(b"\x83\xef\x01")             # sub edi, 1
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("g", "g3_dw_body")
        a.emit(b"\xc3")
        _end_fn(a, "elf_dowhile_posttest", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g3_canonical_loops.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ counted for-loop: acc=0; for (i=0; i<ecx; i+=1) acc += i; return acc;
        s = _fn(a, "pe_for_counted_sum")
        a.emit(b"\x31\xc0")                 # xor eax, eax (acc)
        a.emit(b"\x31\xd2")                 # xor edx, edx (i)
        a.jmp_short("g3_pe_cond")
        a.label("g3_pe_body")
        a.emit(b"\x01\xd0")                 # add eax, edx
        a.emit(b"\x83\xc2\x01")             # add edx, 1
        a.label("g3_pe_cond")
        a.emit(b"\x39\xca")                 # cmp edx, ecx
        a.jcc_short("l", "g3_pe_body")
        a.emit(b"\xc3")
        _end_fn(a, "pe_for_counted_sum", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g3_canonical_loops.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_for_counted_sum": {
                **elf_info["meta"]["fns"]["elf_for_counted_sum"],
                "expected_flow": "Ready",
                "expected_loop_kind": "for",
                "forbid_while_true_break": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 0},
                    {"args": [1], "expected": 0},
                    {"args": [5], "expected": 10},
                    {"args": [10], "expected": 45},
                    {"args": [u32(-3)], "expected": 0},
                ],
            },
            "elf_for_mem2reg_sum": {
                **elf_info["meta"]["fns"]["elf_for_mem2reg_sum"],
                "expected_flow": "Ready",
                "expected_loop_kind": "for",
                "forbid_while_true_break": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 0},
                    {"args": [5], "expected": 10},
                    {"args": [10], "expected": 45},
                    {"args": [u32(-1)], "expected": 0},
                ],
            },
            "elf_while_pretest": {
                **elf_info["meta"]["fns"]["elf_while_pretest"],
                "expected_flow": "Ready",
                "expected_loop_kind": "while",
                "forbid_while_true_break": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 0},
                    {"args": [u32(-2)], "expected": 0},
                    {"args": [1], "expected": 1},
                    {"args": [5], "expected": 9},
                    {"args": [6], "expected": 12},
                ],
            },
            "elf_dowhile_posttest": {
                **elf_info["meta"]["fns"]["elf_dowhile_posttest"],
                "expected_flow": "Ready",
                "expected_loop_kind": "do_while",
                "forbid_while_true_break": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 1},
                    {"args": [u32(-5)], "expected": 1},
                    {"args": [1], "expected": 1},
                    {"args": [5], "expected": 5},
                ],
            },
        },
        "pe_functions": {
            "pe_for_counted_sum": {
                **pe_info["meta"]["fns"]["pe_for_counted_sum"],
                "expected_flow": "Ready",
                "expected_loop_kind": "for",
                "forbid_while_true_break": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 0},
                    {"args": [4], "expected": 6},
                    {"args": [10], "expected": 45},
                ],
            },
        },
    }


def gen_group4_temp_copy_cast(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # ((edi + 3) * 5) ^ ((esi & 0xff) << 2)
        s = _fn(a, "elf_arith_chain")
        a.emit(b"\x89\xf8")                     # mov eax, edi
        a.emit(b"\x83\xc0\x03")                 # add eax, 3
        a.emit(b"\x6b\xc0\x05")                 # imul eax, eax, 5
        a.emit(b"\x89\xf1")                     # mov ecx, esi
        a.emit(b"\x81\xe1\xff\x00\x00\x00")     # and ecx, 0xff
        a.emit(b"\xc1\xe1\x02")                 # shl ecx, 2
        a.emit(b"\x31\xc8")                     # xor eax, ecx
        a.emit(b"\xc3")
        _end_fn(a, "elf_arith_chain", s, fns)

        # ((edi & 0x0f0f) | (esi & 0xf0f0)) + 7
        s = _fn(a, "elf_bitmask_blend")
        a.emit(b"\x89\xf8")                     # mov eax, edi
        a.emit(b"\x25\x0f\x0f\x00\x00")         # and eax, 0x0f0f
        a.emit(b"\x89\xf1")                     # mov ecx, esi
        a.emit(b"\x81\xe1\xf0\xf0\x00\x00")     # and ecx, 0xf0f0
        a.emit(b"\x09\xc8")                     # or eax, ecx
        a.emit(b"\x83\xc0\x07")                 # add eax, 7
        a.emit(b"\xc3")
        _end_fn(a, "elf_bitmask_blend", s, fns)

        # Redundant copy chain: mov eax, edi; mov ecx, eax; mov edx, ecx; add edx, esi; mov eax, edx; ret
        s = _fn(a, "elf_redundant_copy_chain")
        a.emit(b"\x89\xf8")                     # mov eax, edi
        a.emit(b"\x89\xc1")                     # mov ecx, eax
        a.emit(b"\x89\xca")                     # mov edx, ecx
        a.emit(b"\x01\xf2")                     # add edx, esi
        a.emit(b"\x89\xd0")                     # mov eax, edx
        a.emit(b"\xc3")
        _end_fn(a, "elf_redundant_copy_chain", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g4_temp_copy_cast.elf"
    elf_path.write_bytes(elf_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "elf_functions": {
            "elf_arith_chain": {
                **elf_info["meta"]["fns"]["elf_arith_chain"],
                "expected_flow": "Ready",
                "max_temp_decls": 2,
                "max_redundant_casts": 2,
                "c_harness": "int2",
                "vectors": [
                    {"args": [1, 2], "expected": u32(((1 + 3) * 5) ^ ((2 & 0xFF) << 2))},
                    {"args": [0, 0x1FF], "expected": u32(((0 + 3) * 5) ^ ((0x1FF & 0xFF) << 2))},
                    {"args": [10, 7], "expected": u32(((10 + 3) * 5) ^ ((7 & 0xFF) << 2))},
                ],
            },
            "elf_bitmask_blend": {
                **elf_info["meta"]["fns"]["elf_bitmask_blend"],
                "expected_flow": "Ready",
                "max_temp_decls": 2,
                "max_redundant_casts": 2,
                "c_harness": "int2",
                "vectors": [
                    {"args": [0xABCD, 0x1234], "expected": u32(((0xABCD & 0x0F0F) | (0x1234 & 0xF0F0)) + 7)},
                    {"args": [0, 0], "expected": 7},
                ],
            },
            "elf_redundant_copy_chain": {
                **elf_info["meta"]["fns"]["elf_redundant_copy_chain"],
                "expected_flow": "Ready",
                "max_temp_decls": 1,
                "max_redundant_casts": 1,
                "c_harness": "int2",
                "vectors": [
                    {"args": [10, 20], "expected": 30},
                    {"args": [0xFFFF_FFFF, 2], "expected": 1},
                ],
            },
        },
    }


def gen_group5_switch_ifelse(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], ro_va: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        ro_abs64_va = ro_va
        ro_rel32_va = ro_va + 32

        # Biased -no-pie abs64 switch: keys 10, 11, 12, 13 -> 101..104, default 999
        s = _fn(a, "elf_dense_switch_abs64")
        a.emit(b"\x83\xef\x0a")                             # sub edi, 10
        a.emit(b"\x83\xff\x03")                             # cmp edi, 3
        a.jcc_short("a", "g5_a_def")
        a.emit(b"\x89\xf8")                                 # mov eax, edi
        a.emit(b"\xff\x24\xc5" + struct.pack("<I", ro_abs64_va))
        t_abs: list[int] = []
        for i, val in enumerate([101, 102, 103, 104]):
            t_abs.append(a.label(f"g5_a_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g5_a_def")
        a.mov_eax_imm(999)
        a.emit(b"\xc3")
        _end_fn(a, "elf_dense_switch_abs64", s, fns)

        # Biased PIC rel32 switch: keys 5, 6, 7 -> 501..503, default 888
        s = _fn(a, "elf_dense_switch_rel32")
        a.emit(b"\x83\xef\x05")
        a.emit(b"\x83\xff\x02")
        a.jcc_short("a", "g5_b_def")
        a.lea_rcx_rip(ro_rel32_va)
        a.emit(b"\x48\x63\x04\xb9")
        a.emit(b"\x48\x01\xc8")
        a.emit(b"\xff\xe0")
        t_rel: list[int] = []
        for i, val in enumerate([501, 502, 503]):
            t_rel.append(a.label(f"g5_b_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g5_b_def")
        a.mov_eax_imm(888)
        a.emit(b"\xc3")
        _end_fn(a, "elf_dense_switch_rel32", s, fns)

        # 4-way if-else-if chain
        s = _fn(a, "elf_nested_ifelse_chain")
        a.emit(b"\x83\xff\x01")
        a.jcc_short("ne", "g5_c_2")
        a.mov_eax_imm(11)
        a.emit(b"\xc3")
        a.label("g5_c_2")
        a.emit(b"\x83\xff\x02")
        a.jcc_short("ne", "g5_c_3")
        a.mov_eax_imm(22)
        a.emit(b"\xc3")
        a.label("g5_c_3")
        a.emit(b"\x83\xff\x03")
        a.jcc_short("ne", "g5_c_def")
        a.mov_eax_imm(33)
        a.emit(b"\xc3")
        a.label("g5_c_def")
        a.mov_eax_imm(44)
        a.emit(b"\xc3")
        _end_fn(a, "elf_nested_ifelse_chain", s, fns)

        ro_bytes = (
            b"".join(struct.pack("<Q", t) for t in t_abs)
            + _pack_rel32_table(ro_rel32_va, t_rel)
        )
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}, ro_bytes, b""

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g5_switch_ifelse.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ 4-way if-else-if chain
        s = _fn(a, "pe_nested_ifelse_chain")
        a.emit(b"\x83\xf9\x01")
        a.jcc_short("ne", "g5_pe_2")
        a.mov_eax_imm(11)
        a.emit(b"\xc3")
        a.label("g5_pe_2")
        a.emit(b"\x83\xf9\x02")
        a.jcc_short("ne", "g5_pe_3")
        a.mov_eax_imm(22)
        a.emit(b"\xc3")
        a.label("g5_pe_3")
        a.emit(b"\x83\xf9\x03")
        a.jcc_short("ne", "g5_pe_def")
        a.mov_eax_imm(33)
        a.emit(b"\xc3")
        a.label("g5_pe_def")
        a.mov_eax_imm(44)
        a.emit(b"\xc3")
        _end_fn(a, "pe_nested_ifelse_chain", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g5_switch_ifelse.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_dense_switch_abs64": {
                **elf_info["meta"]["fns"]["elf_dense_switch_abs64"],
                "expected_flow": "Ready",
                "case_keys": [10, 11, 12, 13],
                "forbid_goto": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [10], "expected": 101},
                    {"args": [11], "expected": 102},
                    {"args": [12], "expected": 103},
                    {"args": [13], "expected": 104},
                    {"args": [9], "expected": 999},
                    {"args": [14], "expected": 999},
                ],
            },
            "elf_dense_switch_rel32": {
                **elf_info["meta"]["fns"]["elf_dense_switch_rel32"],
                "expected_flow": "Ready",
                "case_keys": [5, 6, 7],
                "forbid_goto": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [5], "expected": 501},
                    {"args": [6], "expected": 502},
                    {"args": [7], "expected": 503},
                    {"args": [4], "expected": 888},
                    {"args": [8], "expected": 888},
                ],
            },
            "elf_nested_ifelse_chain": {
                **elf_info["meta"]["fns"]["elf_nested_ifelse_chain"],
                "expected_flow": "Ready",
                "require_else_if": True,
                "forbid_goto": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [1], "expected": 11},
                    {"args": [2], "expected": 22},
                    {"args": [3], "expected": 33},
                    {"args": [9], "expected": 44},
                ],
            },
        },
        "pe_functions": {
            "pe_nested_ifelse_chain": {
                **pe_info["meta"]["fns"]["pe_nested_ifelse_chain"],
                "expected_flow": "Ready",
                "require_else_if": True,
                "forbid_goto": True,
                "c_harness": "int1",
                "vectors": [
                    {"args": [1], "expected": 11},
                    {"args": [2], "expected": 22},
                    {"args": [3], "expected": 33},
                    {"args": [0], "expected": 44},
                ],
            },
        },
    }


def gen_group6_valid_c99(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        ro_switch_va = ro_va              # 4 * 8 = 32 bytes
        ro_const_va = ro_va + 32          # 4 bytes: 0x1234

        # 1. Arithmetic + counted for loop
        s = _fn(a, "elf_arith_loop_c99")
        a.emit(b"\x31\xc0")                 # acc = 0
        a.emit(b"\x31\xc9")                 # i = 0
        a.jmp_short("g6_lp_cond")
        a.label("g6_lp_body")
        a.emit(b"\x01\xc8")                 # acc += i
        a.emit(b"\x83\xc1\x01")             # i += 1
        a.label("g6_lp_cond")
        a.emit(b"\x39\xf9")                 # cmp i, edi
        a.jcc_short("l", "g6_lp_body")
        a.emit(b"\x83\xc0\x03")             # acc += 3
        a.emit(b"\xc3")
        _end_fn(a, "elf_arith_loop_c99", s, fns)

        # 2. Struct field read/write: eax = p->f0 + esi; p->f4 = eax; return eax;
        s = _fn(a, "elf_struct_field_rw")
        a.emit(b"\x8b\x07")                 # mov eax, [rdi]
        a.emit(b"\x01\xf0")                 # add eax, esi
        a.emit(b"\x89\x47\x04")             # mov [rdi+4], eax
        a.emit(b"\xc3")
        _end_fn(a, "elf_struct_field_rw", s, fns)

        # 3. .rodata global constant read + add
        s = _fn(a, "elf_rodata_const_add")
        a.mov_eax_rip(ro_const_va)          # mov eax, [rip + ro_const_va]
        a.emit(b"\x01\xf8")                 # add eax, edi
        a.emit(b"\xc3")
        _end_fn(a, "elf_rodata_const_add", s, fns)

        # 4. Jump-table switch (keys 10..13)
        s = _fn(a, "elf_switch_c99")
        a.emit(b"\x83\xef\x0a")
        a.emit(b"\x83\xff\x03")
        a.jcc_short("a", "g6_sw_def")
        a.emit(b"\x89\xf8")
        a.emit(b"\xff\x24\xc5" + struct.pack("<I", ro_switch_va))
        t_sw: list[int] = []
        for i, val in enumerate([201, 202, 203, 204]):
            t_sw.append(a.label(f"g6_sw_c{i}"))
            a.mov_eax_imm(val)
            a.emit(b"\xc3")
        a.label("g6_sw_def")
        a.mov_eax_imm(999)
        a.emit(b"\xc3")
        _end_fn(a, "elf_switch_c99", s, fns)

        # 5. Scalar FP double: (xmm0 + xmm1) * xmm2
        s = _fn(a, "elf_fp_double_c99")
        a.emit(b"\xf2\x0f\x58\xc1")         # addsd xmm0, xmm1
        a.emit(b"\xf2\x0f\x59\xc2")         # mulsd xmm0, xmm2
        a.emit(b"\xc3")
        _end_fn(a, "elf_fp_double_c99", s, fns)

        # 6. ELF64 fs:[0x28] stack canary
        s = _fn(a, "elf_canary_c99")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x20")
        a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00")
        a.emit(b"\x48\x89\x45\xf8")
        a.emit(b"\x31\xc0")
        a.emit(b"\x89\x7d\xec")
        a.emit(b"\x8b\x45\xec")
        a.emit(b"\x83\xc0\x05")
        a.emit(b"\x48\x8b\x55\xf8")
        a.emit(b"\x64\x48\x2b\x14\x25\x28\x00\x00\x00")
        a.jcc_short("ne", "g6_can_fail")
        a.emit(b"\xc9\xc3")
        a.label("g6_can_fail")
        a.call_rel32(plt["__stack_chk_fail"])
        _end_fn(a, "elf_canary_c99", s, fns)

        ro_bytes = (
            b"".join(struct.pack("<Q", t) for t in t_sw)
            + struct.pack("<I", 0x1234)
        )
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}, ro_bytes, b""

    elf_bytes, elf_info = build_elf_image(plt_names=["__stack_chk_fail"], code_builder=elf_builder)
    elf_path = out_dir / "g6_valid_c99.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ arithmetic + counted loop
        s = _fn(a, "pe_arith_loop_c99")
        a.emit(b"\x31\xc0")
        a.emit(b"\x31\xd2")
        a.jmp_short("g6_pe_cond")
        a.label("g6_pe_body")
        a.emit(b"\x01\xd0")
        a.emit(b"\x83\xc2\x01")
        a.label("g6_pe_cond")
        a.emit(b"\x39\xca")
        a.jcc_short("l", "g6_pe_body")
        a.emit(b"\x83\xc0\x03")
        a.emit(b"\xc3")
        _end_fn(a, "pe_arith_loop_c99", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g6_valid_c99.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_arith_loop_c99": {
                **elf_info["meta"]["fns"]["elf_arith_loop_c99"],
                "expected_flow": "Ready",
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 3},
                    {"args": [5], "expected": 13},
                    {"args": [10], "expected": 48},
                ],
            },
            "elf_struct_field_rw": {
                **elf_info["meta"]["fns"]["elf_struct_field_rw"],
                "expected_flow": "Ready",
                "c_harness": "struct_rw",
                "vectors": [
                    {"f0": 10, "f4": 99, "arg2": 5, "expected": 15, "expected_f4": 15},
                    {"f0": 100, "f4": 0, "arg2": 23, "expected": 123, "expected_f4": 123},
                ],
            },
            "elf_rodata_const_add": {
                **elf_info["meta"]["fns"]["elf_rodata_const_add"],
                "expected_flow": "Ready",
                "c_harness": "compile_only",
            },
            "elf_switch_c99": {
                **elf_info["meta"]["fns"]["elf_switch_c99"],
                "expected_flow": "Ready",
                "c_harness": "int1",
                "vectors": [
                    {"args": [10], "expected": 201},
                    {"args": [12], "expected": 203},
                    {"args": [0], "expected": 999},
                ],
            },
            "elf_fp_double_c99": {
                **elf_info["meta"]["fns"]["elf_fp_double_c99"],
                "expected_flow": "Ready",
                "c_harness": "fp3_fp",
                "vectors": [
                    {"args": ["1.5", "2.5", "3.0"], "expected": 12.0},
                    {"args": ["-2.0", "5.0", "0.5"], "expected": 1.5},
                ],
            },
            "elf_canary_c99": {
                **elf_info["meta"]["fns"]["elf_canary_c99"],
                "expected_flow": "Ready",
                "c_harness": "compile_only",
            },
        },
        "pe_functions": {
            "pe_arith_loop_c99": {
                **pe_info["meta"]["fns"]["pe_arith_loop_c99"],
                "expected_flow": "Ready",
                "c_harness": "int1",
                "vectors": [
                    {"args": [0], "expected": 3},
                    {"args": [5], "expected": 13},
                    {"args": [10], "expected": 48},
                ],
            },
        },
    }


def gen_group7_callees_phis_overlay(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, _plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Direct verified leaf callee
        s = _fn(a, "elf_leaf_helper")
        a.emit(b"\x8d\x47\x07\xc3")         # lea eax, [rdi+7]; ret
        _end_fn(a, "elf_leaf_helper", s, fns)

        # Caller invoking elf_leaf_helper + adding esi
        s = _fn(a, "elf_caller_with_direct_callee")
        a.emit(b"\x48\x83\xec\x18")         # sub rsp, 0x18
        a.emit(b"\x89\x74\x24\x08")         # mov [rsp+8], esi
        a.call_rel32("elf_leaf_helper")
        a.emit(b"\x03\x44\x24\x08")         # add eax, [rsp+8]
        a.emit(b"\x48\x83\xc4\x18\xc3")
        _end_fn(a, "elf_caller_with_direct_callee", s, fns)

        # -O0 diamond mem2reg with Phi variable merge
        s = _fn(a, "elf_diamond_mem2reg_phi")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\x89\x7d\xfc")             # [rbp-4] = edi
        a.emit(b"\x83\x7d\xfc\x0a")         # cmp [rbp-4], 10
        a.jcc_short("le", "g7_else")
        a.emit(b"\xc7\x45\xf8\x2a\x00\x00\x00")
        a.jmp_short("g7_join")
        a.label("g7_else")
        a.emit(b"\xc7\x45\xf8\x07\x00\x00\x00")
        a.label("g7_join")
        a.emit(b"\x8b\x45\xf8")
        a.emit(b"\x03\x45\xfc")
        a.emit(b"\xc9\xc3")
        _end_fn(a, "elf_diamond_mem2reg_phi", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[1][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder)
    elf_path = out_dir / "g7_callees_overlay.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ [rsp+off] diamond phi merge
        s = _fn(a, "pe_diamond_mem2reg_phi")
        a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\x89\x4c\x24\x20")
        a.emit(b"\x83\x7c\x24\x20\x0a")
        a.jcc_short("le", "g7_pe_else")
        a.emit(b"\xc7\x44\x24\x24\x2a\x00\x00\x00")
        a.jmp_short("g7_pe_join")
        a.label("g7_pe_else")
        a.emit(b"\xc7\x44\x24\x24\x07\x00\x00\x00")
        a.label("g7_pe_join")
        a.emit(b"\x8b\x44\x24\x24")
        a.emit(b"\x03\x44\x24\x20")
        a.emit(b"\x48\x83\xc4\x28\xc3")
        _end_fn(a, "pe_diamond_mem2reg_phi", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g7_callees_overlay.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {
            "elf_leaf_helper": elf_info["meta"]["fns"]["elf_leaf_helper"],
            "elf_caller_with_direct_callee": {
                **elf_info["meta"]["fns"]["elf_caller_with_direct_callee"],
                "expected_flow": "Ready",
                "callee_va": elf_info["meta"]["fns"]["elf_leaf_helper"]["va"],
            },
            "elf_diamond_mem2reg_phi": {
                **elf_info["meta"]["fns"]["elf_diamond_mem2reg_phi"],
                "expected_flow": "Ready",
                "c_harness": "int1",
                "vectors": [
                    {"args": [11], "expected": 53},
                    {"args": [10], "expected": 17},
                    {"args": [3], "expected": 10},
                ],
            },
        },
        "pe_functions": {
            "pe_diamond_mem2reg_phi": {
                **pe_info["meta"]["fns"]["pe_diamond_mem2reg_phi"],
                "expected_flow": "Ready",
                "c_harness": "int1",
                "vectors": [
                    {"args": [11], "expected": 53},
                    {"args": [10], "expected": 17},
                ],
            },
        },
    }


def gen_group8_fail_closed_negatives(out_dir: Path) -> dict[str, Any]:
    rodata = b"\x01\x02\x03\x04\x05\x06\x07\x08" * 4

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 1. Opaque instruction (cpuid)
        s = _fn(a, "neg_opaque_insn")
        a.emit(b"\x89\xf8")                 # mov eax, edi
        a.emit(b"\x0f\xa2")                 # cpuid
        a.emit(b"\xc3")
        _end_fn(a, "neg_opaque_insn", s, fns)

        # 2. Unresolved indirect call
        s = _fn(a, "neg_indirect_call")
        a.emit(b"\x48\x89\xf8")             # mov rax, rdi
        a.emit(b"\xff\xd0")                 # call rax
        a.emit(b"\xc3")
        _end_fn(a, "neg_indirect_call", s, fns)

        # 3. Write to read-only .rodata
        s = _fn(a, "neg_rodata_write")
        a.lea_rdi_rip(ro_va)
        a.emit(b"\xc7\x07\x05\x00\x00\x00") # mov dword ptr [rdi], 5
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "neg_rodata_write", s, fns)

        # 4. Escaped stack slot
        s = _fn(a, "neg_escaped_stack")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\xc7\x45\xfc\x2a\x00\x00\x00")
        a.emit(b"\x48\x8d\x7d\xfc")
        a.call_rel32(plt["ext_helper"])
        a.emit(b"\x8b\x45\xfc\xc9\xc3")
        _end_fn(a, "neg_escaped_stack", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(
        plt_names=["ext_helper"],
        rodata_payload=rodata,
        code_builder=elf_builder,
    )
    elf_path = out_dir / "g8_fail_closed.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # PE32+ escaped stack slot
        s = _fn(a, "pe_neg_escaped_stack")
        a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\xc7\x44\x24\x20\x2a\x00\x00\x00")
        a.emit(b"\x48\x8d\x4c\x24\x20")     # lea rcx, [rsp+0x20]
        disp = iat["ext_helper"] - (a.va() + 6)
        a.emit(b"\xff\x15" + struct.pack("<i", disp))
        a.emit(b"\x8b\x44\x24\x20")
        a.emit(b"\x48\x83\xc4\x28\xc3")
        _end_fn(a, "pe_neg_escaped_stack", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(
        imports=[("KERNEL32.dll", ["ext_helper"])],
        code_builder=pe_builder,
    )
    pe_path = out_dir / "g8_fail_closed.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "elf_functions": {k: {**v, "expected_flow": "Partial"} for k, v in elf_info["meta"]["fns"].items()},
        "pe_functions": {k: {**v, "expected_flow": "Partial"} for k, v in pe_info["meta"]["fns"].items()},
    }


def gen_group10_mcp_parity(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], _ro: int, _data: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Ready function: compound && + counted loop
        s = _fn(a, "mcp_ready_and_loop")
        a.emit(b"\x85\xff")                 # test edi, edi
        a.jcc_short("le", "g10_ret0")
        a.emit(b"\x83\xfe\x10")             # cmp esi, 16
        a.jcc_short("ge", "g10_ret0")
        a.emit(b"\x31\xc0")                 # acc = 0
        a.emit(b"\x31\xc9")                 # i = 0
        a.jmp_short("g10_lp_cond")
        a.label("g10_lp_body")
        a.emit(b"\x01\xc8")                 # acc += i
        a.emit(b"\x83\xc1\x01")             # i += 1
        a.label("g10_lp_cond")
        a.emit(b"\x39\xf1")                 # cmp ecx, esi
        a.jcc_short("l", "g10_lp_body")
        a.emit(b"\x01\xf8")                 # acc += edi
        a.emit(b"\xc3")
        a.label("g10_ret0")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "mcp_ready_and_loop", s, fns)

        # Partial sibling: escaped stack
        s = _fn(a, "mcp_partial_escaped")
        a.emit(b"\x55\x48\x89\xe5\x48\x83\xec\x10")
        a.emit(b"\xc7\x45\xfc\x2a\x00\x00\x00")
        a.emit(b"\x48\x8d\x7d\xfc")
        a.call_rel32(plt["ext_helper"])
        a.emit(b"\x8b\x45\xfc\xc9\xc3")
        _end_fn(a, "mcp_partial_escaped", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        return a.finalize(), fns[0][1], fdes, syms, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    elf_bytes, elf_info = build_elf_image(plt_names=["ext_helper"], code_builder=elf_builder)
    elf_path = out_dir / "g10_mcp_cvalid.elf"
    elf_path.write_bytes(elf_bytes)

    def pe_builder(text_va: int, _iat: dict[str, int], _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_mcp_ready_and")
        a.emit(b"\x85\xc9")
        a.jcc_short("le", "g10_pe_ret0")
        a.emit(b"\x83\xfa\x10")
        a.jcc_short("ge", "g10_pe_ret0")
        a.emit(b"\x89\xc8\x01\xd0\xc3")
        a.label("g10_pe_ret0")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "pe_mcp_ready_and", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        return a.finalize(), fns[0][1], pdata, {"fns": {n: {"va": va, "size": sz} for n, va, sz in fns}}

    pe_bytes, pe_info = build_pe_image(imports=[], code_builder=pe_builder)
    pe_path = out_dir / "g10_mcp_cvalid.exe"
    pe_path.write_bytes(pe_bytes)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "min_analysis_version": MIN_ANALYSIS_VERSION,
        "ready_va": elf_info["meta"]["fns"]["mcp_ready_and_loop"]["va"],
        "ready_size": elf_info["meta"]["fns"]["mcp_ready_and_loop"]["size"],
        "partial_va": elf_info["meta"]["fns"]["mcp_partial_escaped"]["va"],
        "partial_size": elf_info["meta"]["fns"]["mcp_partial_escaped"]["size"],
        "pe_ready_va": pe_info["meta"]["fns"]["pe_mcp_ready_and"]["va"],
        "pe_ready_size": pe_info["meta"]["fns"]["pe_mcp_ready_and"]["size"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.10 blind control fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_group1_compound_and(args.out_dir)
    g2 = gen_group2_compound_or_nan(args.out_dir)
    g3 = gen_group3_canonical_loops(args.out_dir)
    g4 = gen_group4_temp_copy_cast(args.out_dir)
    g5 = gen_group5_switch_ifelse(args.out_dir)
    g6 = gen_group6_valid_c99(args.out_dir)
    g7 = gen_group7_callees_phis_overlay(args.out_dir)
    g8 = gen_group8_fail_closed_negatives(args.out_dir)
    g10 = gen_group10_mcp_parity(args.out_dir)

    # Group 9 cross-references rich Ready functions from groups 1, 2, 3, 4, 5
    g9 = {
        "targets": [
            {"file": g1["elf_file"], "name": "elf_and_two_guards", "va": g1["elf_functions"]["elf_and_two_guards"]["va"]},
            {"file": g1["pe_file"], "name": "pe_and_two_guards", "va": g1["pe_functions"]["pe_and_two_guards"]["va"]},
            {"file": g2["elf_file"], "name": "elf_or_two_guards", "va": g2["elf_functions"]["elf_or_two_guards"]["va"]},
            {"file": g3["elf_file"], "name": "elf_for_counted_sum", "va": g3["elf_functions"]["elf_for_counted_sum"]["va"]},
            {"file": g3["pe_file"], "name": "pe_for_counted_sum", "va": g3["pe_functions"]["pe_for_counted_sum"]["va"]},
            {"file": g4["elf_file"], "name": "elf_arith_chain", "va": g4["elf_functions"]["elf_arith_chain"]["va"]},
            {"file": g5["elf_file"], "name": "elf_dense_switch_abs64", "va": g5["elf_functions"]["elf_dense_switch_abs64"]["va"]},
        ]
    }

    groups = {
        "compound_and_short_circuit": g1,
        "compound_or_and_nan_safety": g2,
        "canonical_loop_structuring": g3,
        "temp_copy_cast_simplification": g4,
        "clean_switch_and_ifelse": g5,
        "valid_c99_emission": g6,
        "callees_phis_and_overlay_sanitization": g7,
        "c_valid_fail_closed_negatives": g8,
        "span_provenance_and_determinism": g9,
        "mcp_parity_and_version_gate": g10,
    }

    if args.write_reference:
        ref = {
            "suite": "r4.18.10",
            "contract": {
                "schema_version": EXPECTED_SCHEMA_VERSION,
                "min_analysis_version": MIN_ANALYSIS_VERSION,
                "groups_count": len(groups),
            },
            "groups": groups,
        }
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")

    print(f"Generated R4.18.10 fixtures in {args.out_dir} ({len(groups)} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
