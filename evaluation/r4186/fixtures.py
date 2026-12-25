#!/usr/bin/env python3
"""Deterministic generator for R4.18.6 instruction semantics control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 SysV and PE32+ Win64 binaries into
`--out-dir` (default: `target/r4186-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4186/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. test_and_narrow_flags              — ELF64 & PE32+ narrow test (8/16/32/64 reg/imm/mem, js, sets)
  2. mov_extensions_and_bounded_table   — movzx/movsx, red-zone & stack u32, bounded 16B .rodata table + neg unbounded
  3. variable_shifts_and_flag_barrier   — shl/shr/sar eax,cl & shl/shr/sar/rol/ror rax,cl + neg je/js barriers
  4. bt_and_flag_consumers              — bt; setc/jb, cmp multi-consumer ja/je + neg bt; je
  5. sse_scalar_arith_and_constants     — f64 .rodata, f64/f32 add/sub/mul/div, field rw + subsd xmm0,xmm0 soundness
  6. sse_conversions                    — cvtsi2sd/ss, cvttsd2si/cvttss2si (32/64), cvtss2sd, cvtsd2ss
  7. ieee754_ucomi_unordered_nan        — ucomisd ja/jae/jb/jbe/je/jne/jp/jnp, NaN-safe eq, ucomiss jb
  8. abi_fp_args_returns_and_clobbers   — SysV exp/sink_double/xmm6 clobber & Win64 mixed args/xmm6 save/xmm5&6 neg
  9. unknown_effects_block_claims       — AVX vaddsd, x87 fld, packed addpd, stmxcsr, fs:[0x28] canary
  10. cache_version_16_and_mcp_parity   — SQLite v5 analysis_version == 16 + stale 15 miss + live stdio MCP parity
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4186-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4186/reference.json")

EXPECTED_ANALYSIS_VERSION = 16
EXPECTED_SCHEMA_VERSION = 5
STALE_ANALYSIS_VERSION = 15

# Contiguous XMM slot range in Revium's Slot(u8):
# 0..=15 GPRs, 16 ZF, 17..=141 red-zone stack, 142 FIELD_WRITE, 143..=158 XMM0..=XMM15.
XMM_SLOT_BASE = 143
XMM_SLOT_END = 158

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

    def lea_rax_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x05", target_va, 4)

    def addsd_xmm0_rip(self, target_va: int) -> int:
        return self._rel(b"\xf2\x0f\x58\x05", target_va, 4)

    def mulsd_xmm0_rip(self, target_va: int) -> int:
        return self._rel(b"\xf2\x0f\x59\x05", target_va, 4)

    def movsd_xmm0_rip(self, target_va: int) -> int:
        return self._rel(b"\xf2\x0f\x10\x05", target_va, 4)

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
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
    needed: tuple[str, ...] = ("libc.so.6", "libm.so.6"),
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid ELF64 ET_EXEC with optional .rodata, PLT/GOT, PT_GNU_EH_FRAME, and .symtab."""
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

    # Place custom .rodata at start of RO segment so callers know exact VA before code_builder runs.
    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []
    dyn_entries: list[tuple[int, int]] = []

    rodata_va = ro_va
    if rodata_payload:
        ro_blob.extend(rodata_payload)
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_va, ro_file, len(rodata_payload), 0, 0, 16, 0))
        ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))

    code, entry_va, fdes, symbols, meta = code_builder(text_va, plt_thunks, rodata_va)
    rx_size = plt_area_size + len(code)
    assert rx_size <= 0x1000, f".text + .plt exceeded 4 KiB page: {rx_size:#x}"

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
    dynamic_bytes = b""
    if plt_names:
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        got_size = 8 * (3 + len(plt_names))
        rw_size = (got_plt_va - rw_va) + got_size
        rw_buf = bytearray(rw_size)
        rw_buf[0 : len(dynamic_bytes)] = dynamic_bytes
        rw_blob = bytes(rw_buf)
        blobs.append((rw_file, rw_blob))
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file, len(dynamic_bytes), dynstr_sec_idx, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))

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

    return bytes(buf), {"plt_thunks": plt_thunks, "plt_slots": plt_slots, "rodata_va": rodata_va, "entry_va": entry_va, "meta": meta}


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]],
    rdata_prefix: bytes = b"",
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Build a valid PE32+ AMD64 binary with optional .rdata constants, IAT, and .pdata."""
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_va = PE_IMAGE_BASE + PE_RDATA_RVA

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

    code, entry_va, pdata_vas, meta = code_builder(text_va, iat_slots, rdata_va)
    entry_rva = entry_va - PE_IMAGE_BASE

    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)

    rdata = bytearray()
    if rdata_prefix:
        rdata.extend(rdata_prefix)
    directories: dict[int, tuple[int, int]] = {}

    if with_pdata and pdata_vas:
        sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
        rdata.extend(b"\x00" * (align_up(len(rdata), 4) - len(rdata)))
        unwind_rva = PE_RDATA_RVA + len(rdata)
        rdata.extend(b"\x01\x00\x00\x00")
        pdata_off = align_up(len(rdata), 4)
        rdata.extend(b"\x00" * (pdata_off - len(rdata)))
        pdata_rva = PE_RDATA_RVA + pdata_off
        for begin_va, end_va in sorted_pdata:
            rdata.extend(struct.pack("<III", begin_va - PE_IMAGE_BASE, end_va - PE_IMAGE_BASE, unwind_rva))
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

    return bytes(buf), {"iat_slots": iat_slots, "rdata_va": rdata_va, "entry_va": entry_va, "meta": meta}


def _fn(a: Asm, name: str, fns: list[tuple[str, int, int]]) -> int:
    start = a.label(name)
    return start


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


# ---------------------------------------------------------------------------
# Control group builders (1..9; group 10 reuses group 6 ELF fixture)
# ---------------------------------------------------------------------------

def gen_group1_test_and_narrow_flags(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 1. test dil, dil; je
        s = _fn(a, "test_u8_reg_je", fns)
        a.emit(b"\x40\x84\xff")                          # test dil, dil
        a.jcc_short("e", "u8_reg_z")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("u8_reg_z")
        a.emit(b"\x31\xc0\xc3")                          # xor eax, eax; ret
        _end_fn(a, "test_u8_reg_je", s, fns)

        # 2. test dil, 0x05; jne
        s = _fn(a, "test_u8_imm_jne", fns)
        a.emit(b"\x40\xf6\xc7\x05")                      # test dil, 5
        a.jcc_short("ne", "u8_imm_nz")
        a.emit(b"\x31\xc0\xc3")
        a.label("u8_imm_nz")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "test_u8_imm_jne", s, fns)

        # 3. test di, di; js
        s = _fn(a, "test_u16_reg_js", fns)
        a.emit(b"\x66\x85\xff")                          # test di, di
        a.jcc_short("s", "u16_reg_s")
        a.emit(b"\x31\xc0\xc3")
        a.label("u16_reg_s")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "test_u16_reg_js", s, fns)

        # 4. test di, 0x8000; sets al; movzx eax, al
        s = _fn(a, "test_u16_imm_sets", fns)
        a.emit(b"\x66\xf7\xc7\x00\x80")                  # test di, 0x8000
        a.emit(b"\x0f\x98\xc0")                          # sets al
        a.emit(b"\x0f\xb6\xc0")                          # movzx eax, al
        a.emit(b"\xc3")
        _end_fn(a, "test_u16_imm_sets", s, fns)

        # 5. test byte ptr [rdi], 0x04; jne
        s = _fn(a, "test_u8_mem_imm_jne", fns)
        a.emit(b"\xf6\x07\x04")                          # test byte ptr [rdi], 4
        a.jcc_short("ne", "u8_mem_nz")
        a.emit(b"\x31\xc0\xc3")
        a.label("u8_mem_nz")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "test_u8_mem_imm_jne", s, fns)

        # 6. test dword ptr [rdi], 0x10; je
        s = _fn(a, "test_u32_mem_imm_je", fns)
        a.emit(b"\xf7\x07\x10\x00\x00\x00")              # test dword ptr [rdi], 0x10
        a.jcc_short("e", "u32_mem_z")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("u32_mem_z")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "test_u32_mem_imm_je", s, fns)

        # 7. test qword ptr [rdi], rsi; js
        s = _fn(a, "test_u64_mem_reg_js", fns)
        a.emit(b"\x48\x85\x37")                          # test qword ptr [rdi], rsi
        a.jcc_short("s", "u64_mem_s")
        a.emit(b"\x31\xc0\xc3")
        a.label("u64_mem_s")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "test_u64_mem_reg_js", s, fns)

        # 8. test edi, edi; js; je (signed + zero multi-consumer)
        s = _fn(a, "test_u32_signed_and_zero", fns)
        a.emit(b"\x85\xff")                              # test edi, edi
        a.jcc_short("s", "t32_neg")
        a.jcc_short("e", "t32_zero")
        a.mov_eax_imm(2)
        a.emit(b"\xc3")
        a.label("t32_neg")
        a.mov_eax_imm(0xFFFF_FFFF)
        a.emit(b"\xc3")
        a.label("t32_zero")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "test_u32_signed_and_zero", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g1_test_and_narrow_flags.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # pe_test_u8_sets: test cl, cl; sets al; movzx eax, al; ret
        s = _fn(a, "pe_test_u8_sets", fns)
        a.emit(b"\x84\xc9")                              # test cl, cl
        a.emit(b"\x0f\x98\xc0")                          # sets al
        a.emit(b"\x0f\xb6\xc0")                          # movzx eax, al
        a.emit(b"\xc3")
        _end_fn(a, "pe_test_u8_sets", s, fns)

        # pe_test_u16_mem_je: test word ptr [rcx], 0x08; je
        s = _fn(a, "pe_test_u16_mem_je", fns)
        a.emit(b"\x66\xf7\x01\x08\x00")                  # test word ptr [rcx], 8
        a.jcc_short("e", "pe_u16_z")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("pe_u16_z")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "pe_test_u16_mem_je", s, fns)

        # pe_test_u32_js: test ecx, ecx; js
        s = _fn(a, "pe_test_u32_js", fns)
        a.emit(b"\x85\xc9")                              # test ecx, ecx
        a.jcc_short("s", "pe_u32_s")
        a.emit(b"\x31\xc0\xc3")
        a.label("pe_u32_s")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "pe_test_u32_js", s, fns)

        # pe_test_u64_mem_jne: test qword ptr [rcx], rdx; jne
        s = _fn(a, "pe_test_u64_mem_jne", fns)
        a.emit(b"\x48\x85\x11")                          # test qword ptr [rcx], rdx
        a.jcc_short("ne", "pe_u64_nz")
        a.emit(b"\x31\xc0\xc3")
        a.label("pe_u64_nz")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "pe_test_u64_mem_jne", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], code_builder=pe_builder, with_pdata=True)
    pe_path = out_dir / "g1_test_and_narrow_flags.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group2_mov_ext_and_table(out_dir: Path) -> dict[str, Any]:
    table16 = bytes([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F,
    ])

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "movzx_u8_to_u32_reg", fns)
        a.emit(b"\x40\x0f\xb6\xc7\xc3")                  # movzx eax, dil; ret
        _end_fn(a, "movzx_u8_to_u32_reg", s, fns)

        s = _fn(a, "movzx_u16_to_u64_reg", fns)
        a.emit(b"\x48\x0f\xb7\xc7\xc3")                  # movzx rax, di; ret
        _end_fn(a, "movzx_u16_to_u64_reg", s, fns)

        s = _fn(a, "movsx_i8_to_i32_reg", fns)
        a.emit(b"\x40\x0f\xbe\xc7\xc3")                  # movsx eax, dil; ret
        _end_fn(a, "movsx_i8_to_i32_reg", s, fns)

        s = _fn(a, "movsx_i16_to_i64_reg", fns)
        a.emit(b"\x48\x0f\xbf\xc7\xc3")                  # movsx rax, di; ret
        _end_fn(a, "movsx_i16_to_i64_reg", s, fns)

        s = _fn(a, "movzx_u8_mem", fns)
        a.emit(b"\x0f\xb6\x47\x02\xc3")                  # movzx eax, byte ptr [rdi+2]; ret
        _end_fn(a, "movzx_u8_mem", s, fns)

        s = _fn(a, "movsx_i16_mem", fns)
        a.emit(b"\x48\x0f\xbf\x47\x04\xc3")              # movsx rax, word ptr [rdi+4]; ret
        _end_fn(a, "movsx_i16_mem", s, fns)

        s = _fn(a, "redzone_u32_roundtrip", fns)
        a.emit(b"\x89\x7c\x24\xfc")                      # mov dword ptr [rsp-4], edi
        a.emit(b"\x8b\x44\x24\xfc")                      # mov eax, dword ptr [rsp-4]
        a.emit(b"\xc3")
        _end_fn(a, "redzone_u32_roundtrip", s, fns)

        s = _fn(a, "stack_u32_roundtrip", fns)
        a.emit(b"\x48\x83\xec\x10")                      # sub rsp, 0x10
        a.emit(b"\x89\x7c\x24\x04")                      # mov dword ptr [rsp+4], edi
        a.emit(b"\x8b\x44\x24\x04")                      # mov eax, dword ptr [rsp+4]
        a.emit(b"\x48\x83\xc4\x10")                      # add rsp, 0x10
        a.emit(b"\xc3")
        _end_fn(a, "stack_u32_roundtrip", s, fns)

        # Bounded 16-byte .rodata indexed table read (rust_grid_choice shape)
        s = _fn(a, "bounded_rodata_table16", fns)
        a.emit(b"\x83\xe7\x0f")                          # and edi, 0x0f
        a.lea_rax_rip(ro_va)                             # lea rax, [rip + table16]
        a.emit(b"\x0f\xb6\x04\x38")                      # movzx eax, byte ptr [rax + rdi]
        a.emit(b"\xc3")
        _end_fn(a, "bounded_rodata_table16", s, fns)

        # Negative control: unbounded indexed .rodata read (MUST stay Partial)
        s = _fn(a, "unbounded_rodata_table", fns)
        a.lea_rax_rip(ro_va)                             # lea rax, [rip + table16]
        a.emit(b"\x0f\xb6\x04\x38")                      # movzx eax, byte ptr [rax + rdi]
        a.emit(b"\xc3")
        _end_fn(a, "unbounded_rodata_table", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "rodata_table16_va": ro_va,
            "elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns},
        }
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(
        plt_names=[], rodata_payload=table16, code_builder=elf_builder, with_eh_frame=True, with_symtab=True
    )
    elf_path = out_dir / "g2_mov_extensions_and_table.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_movzx_u8_mem", fns)
        a.emit(b"\x0f\xb6\x41\x01\xc3")                  # movzx eax, byte ptr [rcx+1]; ret
        _end_fn(a, "pe_movzx_u8_mem", s, fns)

        s = _fn(a, "pe_movsx_i8_to_i64", fns)
        a.emit(b"\x48\x0f\xbe\xc1\xc3")                  # movsx rax, cl; ret
        _end_fn(a, "pe_movsx_i8_to_i64", s, fns)

        s = _fn(a, "pe_stack_u32_roundtrip", fns)
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x89\x4c\x24\x20")                      # mov dword ptr [rsp+0x20], ecx
        a.emit(b"\x8b\x44\x24\x20")                      # mov eax, dword ptr [rsp+0x20]
        a.emit(b"\x48\x83\xc4\x28")                      # add rsp, 0x28
        a.emit(b"\xc3")
        _end_fn(a, "pe_stack_u32_roundtrip", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], code_builder=pe_builder, with_pdata=True)
    pe_path = out_dir / "g2_mov_extensions_and_table.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group3_variable_shifts(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for name, prefix, body in [
            ("shl32_cl", b"\x89\xf1\x89\xf8", b"\xd3\xe0\xc3"),          # mov ecx, esi; mov eax, edi; shl eax, cl; ret
            ("shr32_cl", b"\x89\xf1\x89\xf8", b"\xd3\xe8\xc3"),          # shr eax, cl; ret
            ("sar32_cl", b"\x89\xf1\x89\xf8", b"\xd3\xf8\xc3"),          # sar eax, cl; ret
            ("shl64_cl", b"\x89\xf1\x48\x89\xf8", b"\x48\xd3\xe0\xc3"),  # shl rax, cl; ret
            ("shr64_cl", b"\x89\xf1\x48\x89\xf8", b"\x48\xd3\xe8\xc3"),  # shr rax, cl; ret
            ("sar64_cl", b"\x89\xf1\x48\x89\xf8", b"\x48\xd3\xf8\xc3"),  # sar rax, cl; ret
            ("rol64_cl", b"\x89\xf1\x48\x89\xf8", b"\x48\xd3\xc0\xc3"),  # rol rax, cl; ret
            ("ror64_cl", b"\x89\xf1\x48\x89\xf8", b"\x48\xd3\xc8\xc3"),  # ror rax, cl; ret
        ]:
            s = _fn(a, name, fns)
            a.emit(prefix + body)
            _end_fn(a, name, s, fns)

        # Negative control: shl eax, cl; je (flags undefined when cl & 31 == 0)
        s = _fn(a, "shl32_cl_je_barrier", fns)
        a.emit(b"\x89\xf1\x89\xf8\xd3\xe0")              # mov ecx, esi; mov eax, edi; shl eax, cl
        a.jcc_short("e", "shl_z")
        a.emit(b"\x83\xc0\x01")                          # add eax, 1
        a.label("shl_z")
        a.emit(b"\xc3")
        _end_fn(a, "shl32_cl_je_barrier", s, fns)

        # Negative control: sar rax, cl; js (flags undefined when cl & 63 == 0)
        s = _fn(a, "sar64_cl_js_barrier", fns)
        a.emit(b"\x89\xf1\x48\x89\xf8\x48\xd3\xf8")      # mov ecx, esi; mov rax, rdi; sar rax, cl
        a.jcc_short("s", "sar_s")
        a.emit(b"\x48\x83\xc0\x01")                      # add rax, 1
        a.label("sar_s")
        a.emit(b"\xc3")
        _end_fn(a, "sar64_cl_js_barrier", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g3_variable_shifts.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group4_bt_and_flags(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # bt edi, 5; setc al; movzx eax, al; ret
        s = _fn(a, "bt_imm_setc", fns)
        a.emit(b"\x0f\xba\xe7\x05")                      # bt edi, 5
        a.emit(b"\x0f\x92\xc0")                          # setc al
        a.emit(b"\x0f\xb6\xc0")                          # movzx eax, al
        a.emit(b"\xc3")
        _end_fn(a, "bt_imm_setc", s, fns)

        # bt rdi, rsi; jb .set; xor eax, eax; ret; .set: mov eax, 1; ret
        s = _fn(a, "bt_reg_jb", fns)
        a.emit(b"\x48\x0f\xa3\xf7")                      # bt rdi, rsi
        a.jcc_short("b", "bt_set")
        a.emit(b"\x31\xc0\xc3")
        a.label("bt_set")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "bt_reg_jb", s, fns)

        # cmp rdi, 10; ja .gt; je .eq; xor eax, eax; ret
        s = _fn(a, "cmp_multi_consumer", fns)
        a.emit(b"\x48\x83\xff\x0a")                      # cmp rdi, 10
        a.jcc_short("a", "cmp_gt")
        a.jcc_short("e", "cmp_eq")
        a.emit(b"\x31\xc0\xc3")
        a.label("cmp_gt")
        a.mov_eax_imm(2)
        a.emit(b"\xc3")
        a.label("cmp_eq")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "cmp_multi_consumer", s, fns)

        # Negative control: bt edi, 5; je (ZF undefined after bt!)
        s = _fn(a, "bt_imm_je_undef", fns)
        a.emit(b"\x0f\xba\xe7\x05")                      # bt edi, 5
        a.jcc_short("e", "bt_z")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("bt_z")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "bt_imm_je_undef", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g4_bt_and_flags.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group5_sse_scalar_arith(out_dir: Path) -> dict[str, Any]:
    consts = struct.pack("<ddffQ", 1.5, 2.25, 0.5, 0.0, 0)
    const_1_5_off = 0
    const_2_25_off = 8

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # f64_rodata_add: addsd xmm0, [rip + 1.5]; ret
        s = _fn(a, "f64_rodata_add", fns)
        a.addsd_xmm0_rip(ro_va + const_1_5_off)
        a.emit(b"\xc3")
        _end_fn(a, "f64_rodata_add", s, fns)

        # f64_arith_chain: add/mul/sub/div sd
        s = _fn(a, "f64_arith_chain", fns)
        a.emit(b"\xf2\x0f\x58\xc1")                      # addsd xmm0, xmm1
        a.emit(b"\xf2\x0f\x59\xc2")                      # mulsd xmm0, xmm2
        a.emit(b"\xf2\x0f\x5c\xc1")                      # subsd xmm0, xmm1
        a.emit(b"\xf2\x0f\x5e\xc2")                      # divsd xmm0, xmm2
        a.emit(b"\xc3")
        _end_fn(a, "f64_arith_chain", s, fns)

        # f32_arith_chain: add/sub/mul/div ss
        s = _fn(a, "f32_arith_chain", fns)
        a.emit(b"\xf3\x0f\x58\xc1")                      # addss xmm0, xmm1
        a.emit(b"\xf3\x0f\x5c\xc2")                      # subss xmm0, xmm2
        a.emit(b"\xf3\x0f\x59\xc1")                      # mulss xmm0, xmm1
        a.emit(b"\xf3\x0f\x5e\xc2")                      # divss xmm0, xmm2
        a.emit(b"\xc3")
        _end_fn(a, "f32_arith_chain", s, fns)

        # f64_field_rw: movsd xmm0, [rdi+8]; addsd xmm0, [rip+2.25]; movsd [rdi+16], xmm0; ret
        s = _fn(a, "f64_field_rw", fns)
        a.emit(b"\xf2\x0f\x10\x47\x08")                  # movsd xmm0, [rdi+8]
        a.addsd_xmm0_rip(ro_va + const_2_25_off)
        a.emit(b"\xf2\x0f\x11\x47\x10")                  # movsd [rdi+16], xmm0
        a.emit(b"\xc3")
        _end_fn(a, "f64_field_rw", s, fns)

        # Soundness control: subsd xmm0, xmm0 MUST NOT fold to 0.0 (NaN - NaN = NaN)
        s = _fn(a, "f64_self_sub_nan", fns)
        a.emit(b"\xf2\x0f\x5c\xc0")                      # subsd xmm0, xmm0
        a.emit(b"\xc3")
        _end_fn(a, "f64_self_sub_nan", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "elf_const_1_5_va": ro_va + const_1_5_off,
            "elf_const_2_25_va": ro_va + const_2_25_off,
            "elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns},
        }
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(
        plt_names=[], rodata_payload=consts, code_builder=elf_builder, with_eh_frame=True, with_symtab=True
    )
    elf_path = out_dir / "g5_sse_scalar_arith.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = _fn(a, "pe_f64_rodata_mul", fns)
        a.mulsd_xmm0_rip(rdata_va + const_1_5_off)
        a.emit(b"\xc3")
        _end_fn(a, "pe_f64_rodata_mul", s, fns)

        s = _fn(a, "pe_f32_add", fns)
        a.emit(b"\xf3\x0f\x58\xc1\xc3")                  # addss xmm0, xmm1; ret
        _end_fn(a, "pe_f32_add", s, fns)

        s = _fn(a, "pe_f64_field_rw", fns)
        a.emit(b"\xf2\x0f\x10\x41\x08")                  # movsd xmm0, [rcx+8]
        a.emit(b"\xf2\x0f\x5c\xc1")                      # subsd xmm0, xmm1
        a.emit(b"\xf2\x0f\x11\x41\x10")                  # movsd [rcx+16], xmm0
        a.emit(b"\xc3")
        _end_fn(a, "pe_f64_field_rw", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "pe_const_1_5_va": rdata_va + const_1_5_off,
            "pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns},
        }
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], rdata_prefix=consts, code_builder=pe_builder, with_pdata=True)
    pe_path = out_dir / "g5_sse_scalar_arith.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group6_sse_conversions(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for name, code_bytes in [
            ("i32_to_f64", b"\xf2\x0f\x2a\xc7\xc3"),         # cvtsi2sd xmm0, edi; ret
            ("i64_to_f64", b"\xf2\x48\x0f\x2a\xc7\xc3"),     # cvtsi2sd xmm0, rdi; ret
            ("i32_to_f32", b"\xf3\x0f\x2a\xc7\xc3"),         # cvtsi2ss xmm0, edi; ret
            ("f64_to_i32_trunc", b"\xf2\x0f\x2c\xc0\xc3"),   # cvttsd2si eax, xmm0; ret
            ("f64_to_i64_trunc", b"\xf2\x48\x0f\x2c\xc0\xc3"),  # cvttsd2si rax, xmm0; ret
            ("f32_to_i32_trunc", b"\xf3\x0f\x2c\xc0\xc3"),   # cvttss2si eax, xmm0; ret
            ("f32_to_f64", b"\xf3\x0f\x5a\xc0\xc3"),         # cvtss2sd xmm0, xmm0; ret
            ("f64_to_f32", b"\xf2\x0f\x5a\xc0\xc3"),         # cvtsd2ss xmm0, xmm0; ret
        ]:
            s = _fn(a, name, fns)
            a.emit(code_bytes)
            _end_fn(a, name, s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g6_sse_conversions.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for name, code_bytes in [
            ("pe_i32_to_f64", b"\xf2\x0f\x2a\xc1\xc3"),         # cvtsi2sd xmm0, ecx; ret
            ("pe_f64_to_i32_trunc", b"\xf2\x0f\x2c\xc0\xc3"),   # cvttsd2si eax, xmm0; ret
            ("pe_f64_to_i64_trunc", b"\xf2\x48\x0f\x2c\xc0\xc3"),  # cvttsd2si rax, xmm0; ret
            ("pe_f32_to_f64", b"\xf3\x0f\x5a\xc0\xc3"),         # cvtss2sd xmm0, xmm0; ret
        ]:
            s = _fn(a, name, fns)
            a.emit(code_bytes)
            _end_fn(a, name, s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {"pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(imports=[], code_builder=pe_builder, with_pdata=True)
    pe_path = out_dir / "g6_sse_conversions.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group7_ieee754_ucomi(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for cc, name in [
            ("a", "ucomisd_ja"),
            ("ae", "ucomisd_jae"),
            ("b", "ucomisd_jb"),
            ("be", "ucomisd_jbe"),
            ("e", "ucomisd_je"),
            ("ne", "ucomisd_jne"),
            ("p", "ucomisd_jp"),
            ("np", "ucomisd_jnp"),
        ]:
            s = _fn(a, name, fns)
            a.emit(b"\x66\x0f\x2e\xc1")                  # ucomisd xmm0, xmm1
            a.jcc_short(cc, f"{name}_t")
            a.emit(b"\x31\xc0\xc3")
            a.label(f"{name}_t")
            a.mov_eax_imm(1)
            a.emit(b"\xc3")
            _end_fn(a, name, s, fns)

        # Compiler NaN-safe equality: ucomisd xmm0, xmm1; jne .ne; jp .ne; mov eax, 1; ret
        s = _fn(a, "ucomisd_nan_safe_eq", fns)
        a.emit(b"\x66\x0f\x2e\xc1")                      # ucomisd xmm0, xmm1
        a.jcc_short("ne", "ns_eq_false")
        a.jcc_short("p", "ns_eq_false")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        a.label("ns_eq_false")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "ucomisd_nan_safe_eq", s, fns)

        # Single precision unordered jb: ucomiss xmm0, xmm1; jb .t
        s = _fn(a, "ucomiss_jb", fns)
        a.emit(b"\x0f\x2e\xc1")                          # ucomiss xmm0, xmm1
        a.jcc_short("b", "ucomiss_jb_t")
        a.emit(b"\x31\xc0\xc3")
        a.label("ucomiss_jb_t")
        a.mov_eax_imm(1)
        a.emit(b"\xc3")
        _end_fn(a, "ucomiss_jb", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g7_ieee754_ucomi.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def gen_group8_abi_fp_calls(out_dir: Path) -> dict[str, Any]:
    consts = struct.pack("<dd", 1.0, 2.0)

    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # sysv_call_exp: exp@plt FP return used by addsd
        s = _fn(a, "sysv_call_exp", fns)
        a.emit(b"\x48\x83\xec\x08")                      # sub rsp, 8
        c_exp = a.call_rel32(plt["exp"])
        a.addsd_xmm0_rip(ro_va)                          # addsd xmm0, [rip + 1.0]
        a.emit(b"\x48\x83\xc4\x08\xc3")                  # add rsp, 8; ret
        _end_fn(a, "sysv_call_exp", s, fns)

        # sysv_call_sink_double: FP arg forwarding
        s = _fn(a, "sysv_call_sink_double", fns)
        a.emit(b"\x48\x83\xec\x08")                      # sub rsp, 8
        a.emit(b"\xf2\x0f\x58\xc1")                      # addsd xmm0, xmm1
        c_sink = a.call_rel32(plt["sink_double"])
        a.emit(b"\x48\x83\xc4\x08\xc3")                  # add rsp, 8; ret
        _end_fn(a, "sysv_call_sink_double", s, fns)

        # Negative: sysv_xmm6_clobber (scalar movsd so only the XMM clobber blocks Ready)
        s = _fn(a, "sysv_xmm6_clobber", fns)
        a.emit(b"\x48\x83\xec\x08")                      # sub rsp, 8
        a.emit(b"\xf2\x0f\x10\xf0")                      # movsd xmm6, xmm0
        c_clob = a.call_rel32(plt["sink_double"])
        a.emit(b"\xf2\x0f\x10\xc6")                      # movsd xmm0, xmm6
        a.emit(b"\x48\x83\xc4\x08\xc3")                  # add rsp, 8; ret
        _end_fn(a, "sysv_xmm6_clobber", s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {
            "elf_calls": {
                "sysv_call_exp": c_exp,
                "sysv_call_sink_double": c_sink,
                "sysv_xmm6_clobber": c_clob,
            },
            "elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns},
        }
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(
        plt_names=["exp", "sink_double"],
        rodata_payload=consts,
        code_builder=elf_builder,
        with_eh_frame=True,
        with_symtab=True,
    )
    elf_path = out_dir / "g8_abi_fp_calls.elf"
    elf_path.write_bytes(elf_data)

    def pe_builder(text_va: int, iat: dict[str, int], rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # win64_mixed_args: positional slots 0=rcx(int), 1=xmm1(f64), 2=r8(int), 3=xmm3(f64)
        s = _fn(a, "win64_mixed_args", fns)
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\x83\xc1\x01")                          # add ecx, 1
        a.emit(b"\xf2\x0f\x58\xc9")                      # addsd xmm1, xmm1
        a.emit(b"\x41\x83\xc0\x02")                      # add r8d, 2
        a.emit(b"\xf2\x0f\x58\xdb")                      # addsd xmm3, xmm3
        c_mix = a.call_rip_mem(iat["mixed_cb"])
        a.emit(b"\x48\x83\xc4\x28\xc3")                  # add rsp, 0x28; ret
        _end_fn(a, "win64_mixed_args", s, fns)

        # win64_xmm6_saved: callee-saved xmm6 saved/restored across call
        s = _fn(a, "win64_xmm6_saved", fns)
        a.emit(b"\x48\x83\xec\x38")                      # sub rsp, 0x38
        a.emit(b"\xf2\x0f\x11\x74\x24\x20")              # movsd [rsp+0x20], xmm6
        a.emit(b"\xf2\x0f\x10\xf0")                      # movsd xmm6, xmm0
        c_saved = a.call_rip_mem(iat["fp_cb"])
        a.emit(b"\xf2\x0f\x58\xc6")                      # addsd xmm0, xmm6
        a.emit(b"\xf2\x0f\x10\x74\x24\x20")              # movsd xmm6, [rsp+0x20]
        a.emit(b"\x48\x83\xc4\x38\xc3")                  # add rsp, 0x38; ret
        _end_fn(a, "win64_xmm6_saved", s, fns)

        # Negative: win64_xmm5_clobber (volatile xmm5 live across call)
        s = _fn(a, "win64_xmm5_clobber", fns)
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\xf2\x0f\x10\xe8")                      # movsd xmm5, xmm0
        c_x5 = a.call_rip_mem(iat["fp_cb"])
        a.emit(b"\xf2\x0f\x58\xc5")                      # addsd xmm0, xmm5
        a.emit(b"\x48\x83\xc4\x28\xc3")                  # add rsp, 0x28; ret
        _end_fn(a, "win64_xmm5_clobber", s, fns)

        # Negative: win64_xmm6_unsaved_clobber (callee-saved xmm6 overwritten without save/restore)
        s = _fn(a, "win64_xmm6_unsaved_clobber", fns)
        a.emit(b"\x48\x83\xec\x28")                      # sub rsp, 0x28
        a.emit(b"\xf2\x0f\x10\xf0")                      # movsd xmm6, xmm0
        c_x6u = a.call_rip_mem(iat["fp_cb"])
        a.emit(b"\xf2\x0f\x58\xc6")                      # addsd xmm0, xmm6
        a.emit(b"\x48\x83\xc4\x28\xc3")                  # add rsp, 0x28; ret
        _end_fn(a, "win64_xmm6_unsaved_clobber", s, fns)

        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "pe_calls": {
                "win64_mixed_args": c_mix,
                "win64_xmm6_saved": c_saved,
                "win64_xmm5_clobber": c_x5,
                "win64_xmm6_unsaved_clobber": c_x6u,
            },
            "pe_functions": {n: {"va": va, "size": sz} for n, va, sz in fns},
        }
        return a.finalize(), fns[0][1], pdata, meta

    pe_data, pe_info = build_pe_image(
        imports=[("libmath.dll", ["mixed_cb", "fp_cb"])],
        code_builder=pe_builder,
        with_pdata=True,
    )
    pe_path = out_dir / "g8_abi_fp_calls.exe"
    pe_path.write_bytes(pe_data)

    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_data),
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_data),
        **elf_info["meta"],
        **pe_info["meta"],
    }


def gen_group9_unknown_effects(out_dir: Path) -> dict[str, Any]:
    def elf_builder(text_va: int, plt: dict[str, int], ro_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for name, code_bytes in [
            ("neg_avx_vaddsd", b"\xc5\xfb\x58\xc1\xc3"),                  # vaddsd xmm0, xmm0, xmm1; ret
            ("neg_x87_fld", b"\xdd\x07\xc3"),                             # fld qword ptr [rdi]; ret
            ("neg_packed_addpd", b"\x66\x0f\x58\xc1\xc3"),                # addpd xmm0, xmm1; ret
            ("neg_stmxcsr", b"\x0f\xae\x1f\xc3"),                         # stmxcsr dword ptr [rdi]; ret
            ("neg_fs_canary", b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00\x31\xc0\xc3"),  # mov rax, fs:[0x28]; xor eax, eax; ret
        ]:
            s = _fn(a, name, fns)
            a.emit(code_bytes)
            _end_fn(a, name, s, fns)

        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(n, va, sz, STB_GLOBAL) for n, va, sz in fns]
        meta = {"elf_functions": {n: {"va": va, "size": sz} for n, va, sz in fns}}
        return a.finalize(), fns[0][1], fdes, syms, meta

    elf_data, elf_info = build_elf_image(plt_names=[], code_builder=elf_builder, with_eh_frame=True, with_symtab=True)
    elf_path = out_dir / "g9_unknown_effects.elf"
    elf_path.write_bytes(elf_data)
    return {"file": elf_path.name, "sha256": sha256_bytes(elf_data), **elf_info["meta"]}


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_group1_test_and_narrow_flags(out_dir)
    g2 = gen_group2_mov_ext_and_table(out_dir)
    g3 = gen_group3_variable_shifts(out_dir)
    g4 = gen_group4_bt_and_flags(out_dir)
    g5 = gen_group5_sse_scalar_arith(out_dir)
    g6 = gen_group6_sse_conversions(out_dir)
    g7 = gen_group7_ieee754_ucomi(out_dir)
    g8 = gen_group8_abi_fp_calls(out_dir)
    g9 = gen_group9_unknown_effects(out_dir)
    g10 = {
        "fixture_file": g6["elf_file"],
        "va": g6["elf_functions"]["f64_to_i32_trunc"]["va"],
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
        "stale_analysis_version": STALE_ANALYSIS_VERSION,
    }

    return {
        "suite": "r4.18.6",
        "contract": {
            "schema_version": EXPECTED_SCHEMA_VERSION,
            "analysis_version": EXPECTED_ANALYSIS_VERSION,
            "stale_analysis_version": STALE_ANALYSIS_VERSION,
            "xmm_slot_base": XMM_SLOT_BASE,
            "xmm_slot_end": XMM_SLOT_END,
            "fp_types": ["Float32", "Float64"],
            "float_preds": [
                "gt",
                "ge",
                "lt_or_unordered",
                "le_or_unordered",
                "eq_or_unordered",
                "ne_or_ordered",
                "unordered",
                "ordered",
            ],
        },
        "groups": {
            "test_and_narrow_flags": g1,
            "mov_extensions_and_bounded_table": g2,
            "variable_shifts_and_flag_barrier": g3,
            "bt_and_flag_consumers": g4,
            "sse_scalar_arith_and_constants": g5,
            "sse_conversions": g6,
            "ieee754_ucomi_unordered_nan": g7,
            "abi_fp_args_returns_and_clobbers": g8,
            "unknown_effects_block_claims": g9,
            "cache_version_16_and_mcp_parity": g10,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate passive R4.18.6 control fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--write-reference", action="store_true")
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")
    print(f"Generated R4.18.6 fixtures in {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
