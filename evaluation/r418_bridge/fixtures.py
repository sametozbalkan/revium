#!/usr/bin/env python3
"""Deterministic generator for 18 passive x86-64 R4.18 Coverage Bridge fixtures.

Generates stripped ELF64 and PE32+ machine-code binaries directly using only
the Python 3 standard library (no compilers required). Every fixture is passive
and must never be executed.

Groups:
  A (1-4):   Pointer chasing, wide struct offsets, indexed/rodata table, int/flags ops
  B (5-7):   PLT/GOT + tail call, RIP-relative global + PLT, PE32+ Win64 IAT call
  C (8-11):  IPA-RA verified callee, callee-saved across unverified ABI,
             64-bit stack spills + push args, red-zone spills + mem xor
  D (12-18): Strict negative / contrary soundness controls

Optionally writes withheld ground truth to `evaluation/r418_bridge/reference.json`
when `--write-reference` is supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r418-bridge-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r418_bridge/reference.json")

ELF_BASE_VA = 0x400000
ELF_TEXT_VA = ELF_BASE_VA + 0x1000
ELF_RODATA_VA = ELF_BASE_VA + 0x2000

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
PF_X = 1
PF_W = 2
PF_R = 4

SHT_NULL = 0
SHT_PROGBITS = 1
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
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_PLTREL = 20
DT_JMPREL = 23

R_X86_64_COPY = 5
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7

STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_IAT = 12
IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000
IMAGE_SCN_MEM_WRITE = 0x8000_0000

# x86-64 register numbers
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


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
    sh_link: int,
    sh_info: int,
    sh_addralign: int,
    sh_entsize: int,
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


def pack_strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\0")
    offsets: dict[str, int] = {}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode("ascii") + b"\0")
    return bytes(out), offsets


def cet_plt_thunk(thunk_va: int, slot_va: int) -> bytes:
    """gcc-13 CET .plt.sec thunk: endbr64; jmp [rip+disp32]; nop4."""
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


class Asm:
    """Tiny deterministic x86-64 emitter with PC-relative label fixups."""

    def __init__(self, base_va: int) -> None:
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str | int, int, int, str]] = []
        # (patch_pos, target(label or abs_va), width, next_va, kind)

    def pos(self) -> int:
        return len(self.buf)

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

    def _rel_branch(self, opcode: bytes, target: str | int, width: int = 4) -> int:
        addr = self.va()
        self.buf.extend(opcode)
        patch = len(self.buf)
        self.buf.extend(b"\0" * width)
        self.fixups.append((patch, target, width, self.va(), "rel"))
        return addr

    def jmp(self, target: str | int, short: bool = False) -> int:
        if short:
            return self._rel_branch(b"\xeb", target, 1)
        return self._rel_branch(b"\xe9", target, 4)

    def jcc(self, cc: str, target: str | int, short: bool = True) -> int:
        short_ops = {
            "o": b"\x70", "no": b"\x71", "b": b"\x72", "ae": b"\x73",
            "e": b"\x74", "ne": b"\x75", "be": b"\x76", "a": b"\x77",
            "s": b"\x78", "ns": b"\x79", "l": b"\x7c", "ge": b"\x7d",
            "le": b"\x7e", "g": b"\x7f",
        }
        near_ops = {
            "o": b"\x0f\x80", "no": b"\x0f\x81", "b": b"\x0f\x82", "ae": b"\x0f\x83",
            "e": b"\x0f\x84", "ne": b"\x0f\x85", "be": b"\x0f\x86", "a": b"\x0f\x87",
            "s": b"\x0f\x88", "ns": b"\x0f\x89", "l": b"\x0f\x8c", "ge": b"\x0f\x8d",
            "le": b"\x0f\x8e", "g": b"\x0f\x8f",
        }
        if short:
            return self._rel_branch(short_ops[cc], target, 1)
        return self._rel_branch(near_ops[cc], target, 4)

    def call_rel32(self, target: str | int) -> int:
        return self._rel_branch(b"\xe8", target, 4)

    def call_rip_mem(self, slot_va: int) -> int:
        addr = self.va()
        self.buf.extend(b"\xff\x15")
        patch = len(self.buf)
        self.buf.extend(b"\0\0\0\0")
        self.fixups.append((patch, slot_va, 4, self.va(), "rel"))
        return addr

    def mov_r64_rip_mem(self, dst_reg: int, slot_va: int) -> int:
        rex = 0x48 | (0x04 if dst_reg >= 8 else 0)
        modrm = ((dst_reg & 7) << 3) | 5
        addr = self.va()
        self.buf.extend(bytes([rex, 0x8B, modrm]))
        patch = len(self.buf)
        self.buf.extend(b"\0\0\0\0")
        self.fixups.append((patch, slot_va, 4, self.va(), "rel"))
        return addr

    def finalize(self) -> bytes:
        for patch, target, width, next_va, kind in self.fixups:
            assert kind == "rel"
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
                raise ValueError(f"unsupported width: {width}")
        return bytes(self.buf)


def build_stripped_elf(
    code: bytes,
    *,
    rodata: bytes = b"",
    entry_va: int = ELF_TEXT_VA,
) -> bytes:
    """Build a minimal stripped ELF64 executable (zero symbols, zero debug sections)."""
    code_file = 0x1000
    rodata_file = 0x2000

    phdrs: list[tuple[int, int, int, int, int, int]] = [
        (PT_LOAD, PF_R | PF_X, code_file, ELF_TEXT_VA, len(code), len(code)),
    ]
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = [
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, ELF_TEXT_VA, code_file, len(code), 0, 0, 16, 0),
    ]
    blobs: list[tuple[int, bytes]] = [(code_file, code)]

    cur_file = code_file + align_up(len(code), 0x1000)
    if rodata:
        assert cur_file <= rodata_file
        phdrs.append((PT_LOAD, PF_R, rodata_file, ELF_RODATA_VA, len(rodata), len(rodata)))
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, ELF_RODATA_VA, rodata_file, len(rodata), 0, 0, 16, 0))
        blobs.append((rodata_file, rodata))
        cur_file = rodata_file + align_up(len(rodata), 0x1000)

    shstr_names = [s[0] for s in sections] + [".shstrtab"]
    shstr, sh_map = pack_strtab(shstr_names)
    shstr_file = cur_file
    shstr_idx = len(sections) + 1
    blobs.append((shstr_file, shstr))
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))

    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64

    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, len(phdrs), 64, shnum, shstr_idx)

    for i, (pt, pf, poff, pva, pfsz, pmsz) in enumerate(phdrs):
        elf_phdr(buf, i, pt, pf, poff, pva, pfsz, pmsz)
    for off, blob in blobs:
        buf[off : off + len(blob)] = blob
    for i, (sname, stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize) in enumerate(sections, start=1):
        elf_shdr(buf, shoff, i, sh_map[sname], stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize)
    return bytes(buf)


def build_elf_with_plt(
    plt_names: list[str],
    copy_names: list[str],
    code_builder: Any,
    *,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a stripped ELF64 with valid .dynsym/.dynstr/.dynamic/.rela.plt/.rela.dyn/.plt.sec/.got.plt.

    `code_builder(text_va, plt_thunks, copy_slots)` returns `(code_bytes, entry_va, meta)`.
    """
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    rx_file, rx_va = 0x2000, ELF_BASE_VA + 0x2000
    rw_file, rw_va = 0x3000, ELF_BASE_VA + 0x3000

    plt_sec_va = rx_va
    text_va = rx_va + 0x100

    dynamic_va = rw_va
    got_plt_va = rw_va + 0x100
    data_va = rw_va + 0x100 + 8 * (3 + len(plt_names))
    data_va = align_up(data_va, 8)

    plt_slots: dict[str, int] = {}
    plt_thunks: dict[str, int] = {}
    plt_sec = bytearray()
    for i, name in enumerate(plt_names):
        slot_va = got_plt_va + 24 + i * 8
        thunk_va = plt_sec_va + i * 16
        plt_slots[name] = slot_va
        plt_thunks[name] = thunk_va
        plt_sec.extend(cet_plt_thunk(thunk_va, slot_va))

    copy_slots: dict[str, int] = {}
    for i, name in enumerate(copy_names):
        copy_slots[name] = data_va + i * 8

    code, entry_va, meta = code_builder(text_va, plt_thunks, copy_slots)

    dyn_names = list(needed) + list(plt_names) + list(copy_names)
    dynstr, dstr_off = pack_strtab(dyn_names)

    dynsym_entries = [b"\0" * 24]
    sym_idx: dict[str, int] = {}
    next_idx = 1
    for name in plt_names:
        dynsym_entries.append(struct.pack("<IBBHQQ", dstr_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, 0, 0, 0))
        sym_idx[name] = next_idx
        next_idx += 1
    for name in copy_names:
        dynsym_entries.append(struct.pack("<IBBHQQ", dstr_off[name], (STB_GLOBAL << 4) | STT_OBJECT, 0, 0, 0, 0))
        sym_idx[name] = next_idx
        next_idx += 1
    dynsym = b"".join(dynsym_entries)

    rela_plt = b"".join(
        struct.pack("<QQq", plt_slots[name], (sym_idx[name] << 32) | R_X86_64_JUMP_SLOT, 0)
        for name in plt_names
    )
    rela_dyn = b"".join(
        struct.pack("<QQq", copy_slots[name], (sym_idx[name] << 32) | R_X86_64_COPY, 0)
        for name in copy_names
    )

    ro_blob = bytearray()
    dynsym_off = 0
    ro_blob.extend(dynsym)
    dynstr_off = len(ro_blob)
    ro_blob.extend(dynstr)
    ro_blob.extend(b"\0" * (align_up(len(ro_blob), 8) - len(ro_blob)))
    rela_dyn_off = len(ro_blob)
    ro_blob.extend(rela_dyn)
    rela_plt_off = len(ro_blob)
    ro_blob.extend(rela_plt)

    dynsym_va = ro_va + dynsym_off
    dynstr_va = ro_va + dynstr_off
    rela_dyn_va = ro_va + rela_dyn_off
    rela_plt_va = ro_va + rela_plt_off

    dyn_entries: list[tuple[int, int]] = [(DT_NEEDED, dstr_off[lib]) for lib in needed]
    dyn_entries.extend([
        (DT_STRTAB, dynstr_va),
        (DT_STRSZ, len(dynstr)),
        (DT_SYMTAB, dynsym_va),
        (DT_SYMENT, 24),
    ])
    if rela_dyn:
        dyn_entries.extend([
            (DT_RELA, rela_dyn_va),
            (DT_RELASZ, len(rela_dyn)),
            (DT_RELAENT, 24),
        ])
    dyn_entries.extend([
        (DT_JMPREL, rela_plt_va),
        (DT_PLTRELSZ, len(rela_plt)),
        (DT_PLTREL, 7),
        (DT_PLTGOT, got_plt_va),
        (DT_NULL, 0),
    ])
    dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    data_len = max(8, len(copy_names) * 8)
    rw_size = (data_va - rw_va) + data_len
    rw_blob = bytearray(rw_size)
    rw_blob[0 : len(dynamic_bytes)] = dynamic_bytes

    sec_names = [".dynsym", ".dynstr"]
    if rela_dyn:
        sec_names.append(".rela.dyn")
    sec_names.extend([".rela.plt", ".plt.sec", ".text", ".dynamic", ".got.plt"])
    if copy_names:
        sec_names.append(".data")
    sec_names.append(".shstrtab")
    shstr, sh_map = pack_strtab(sec_names)

    rx_size = 0x100 + len(code)
    shstr_file = align_up(rw_file + len(rw_blob), 8)
    shoff = align_up(shstr_file + len(shstr), 8)

    # Build section header list dynamically so indices always match
    shdrs: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    # 1: .dynsym (link=2 .dynstr, info=1)
    shdrs.append((".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_va, ro_file + dynsym_off, len(dynsym), 2, 1, 8, 24))
    # 2: .dynstr
    shdrs.append((".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_va, ro_file + dynstr_off, len(dynstr), 0, 0, 1, 0))
    if rela_dyn:
        shdrs.append((".rela.dyn", SHT_RELA, SHF_ALLOC, rela_dyn_va, ro_file + rela_dyn_off, len(rela_dyn), 1, 0, 8, 24))
    got_plt_idx = len(shdrs) + 5  # rela.plt(+1), plt.sec(+2), text(+3), dynamic(+4), got.plt(+5)
    shdrs.append((".rela.plt", SHT_RELA, SHF_ALLOC, rela_plt_va, ro_file + rela_plt_off, len(rela_plt), 1, got_plt_idx, 8, 24))
    shdrs.append((".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16))
    shdrs.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + 0x100, len(code), 0, 0, 16, 0))
    shdrs.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file, len(dynamic_bytes), 2, 0, 8, 16))
    shdrs.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), 8 * (3 + len(plt_names)), 0, 0, 8, 8))
    if copy_names:
        shdrs.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file + (data_va - rw_va), len(copy_names) * 8, 0, 0, 8, 0))
    shstr_idx = len(shdrs) + 1
    shdrs.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))

    shnum = len(shdrs) + 1
    total = shoff + shnum * 64
    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 4, 64, shnum, shstr_idx)

    elf_phdr(buf, 0, PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob))
    elf_phdr(buf, 1, PT_LOAD, PF_R | PF_X, rx_file, rx_va, rx_size, rx_size)
    elf_phdr(buf, 2, PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_blob), len(rw_blob))
    elf_phdr(buf, 3, PT_DYNAMIC, PF_R | PF_W, rw_file, dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8)

    buf[ro_file : ro_file + len(ro_blob)] = ro_blob
    buf[rx_file : rx_file + len(plt_sec)] = plt_sec
    buf[rx_file + 0x100 : rx_file + 0x100 + len(code)] = code
    buf[rw_file : rw_file + len(rw_blob)] = rw_blob
    buf[shstr_file : shstr_file + len(shstr)] = shstr

    for i, (sname, stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize) in enumerate(shdrs, start=1):
        elf_shdr(buf, shoff, i, sh_map[sname], stype, sflags, saddr, soff, ssize, slink, sinfo, salign, sentsize)

    info = {
        "plt_thunks": plt_thunks,
        "plt_slots": plt_slots,
        "copy_slots": copy_slots,
        "entry_va": entry_va,
        "meta": meta,
    }
    return bytes(buf), info


def build_pe_with_iat(
    dll_name: str,
    func_names: list[str],
    code_builder: Any,
) -> tuple[bytes, dict[str, Any]]:
    """Build a minimal valid PE32+ executable with an import directory and IAT."""
    entry_rva = PE_TEXT_RVA
    entry_va = PE_IMAGE_BASE + entry_rva
    iat_rva = PE_DATA_RVA
    iat_slots = {name: PE_IMAGE_BASE + iat_rva + i * 8 for i, name in enumerate(func_names)}

    code, meta = code_builder(entry_va, iat_slots)

    # .rdata: 1 descriptor + null terminator, Hint/Name entries, DLL name, ILT
    rdata = bytearray(40)
    def add_rdata(b: bytes, align: int = 2) -> int:
        pad = align_up(len(rdata), align) - len(rdata)
        rdata.extend(b"\0" * pad)
        off = len(rdata)
        rdata.extend(b)
        return PE_RDATA_RVA + off

    hn_rvas = [add_rdata(b"\x00\x00" + name.encode("ascii") + b"\0", 2) for name in func_names]
    dll_rva = add_rdata(dll_name.encode("ascii") + b"\0", 1)
    ilt_vals = hn_rvas + [0]
    ilt_rva = add_rdata(b"".join(struct.pack("<Q", v) for v in ilt_vals), 8)
    struct.pack_into("<IIIII", rdata, 0, ilt_rva, 0, 0, dll_rva, iat_rva)

    data_sec = b"".join(struct.pack("<Q", v) for v in ilt_vals)

    text_raw = align_up(max(len(code), 0x200), 0x200)
    rdata_raw = align_up(len(rdata), 0x200)
    data_raw = align_up(len(data_sec), 0x200)

    rdata_file = PE_TEXT_FILE + text_raw
    data_file = rdata_file + rdata_raw
    total_file = data_file + data_raw
    size_of_image = align_up(PE_DATA_RVA + len(data_sec), 0x1000)

    buf = bytearray(total_file)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, 3)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    put32(buf, 0x9C, text_raw)
    put32(buf, 0xA8, entry_rva)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, size_of_image)
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)  # CUI
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)

    # Import Directory and IAT Directory
    put32(buf, 0x108 + IMAGE_DIRECTORY_ENTRY_IMPORT * 8, PE_RDATA_RVA)
    put32(buf, 0x10C + IMAGE_DIRECTORY_ENTRY_IMPORT * 8, 40)
    put32(buf, 0x108 + IMAGE_DIRECTORY_ENTRY_IAT * 8, iat_rva)
    put32(buf, 0x10C + IMAGE_DIRECTORY_ENTRY_IAT * 8, len(data_sec))

    secs = [
        (b".text\0\0\0", max(len(code), 16), PE_TEXT_RVA, text_raw, PE_TEXT_FILE, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, code),
        (b".rdata\0\0", len(rdata), PE_RDATA_RVA, rdata_raw, rdata_file, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, bytes(rdata)),
        (b".data\0\0\0", len(data_sec), PE_DATA_RVA, data_raw, data_file, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, data_sec),
    ]
    for i, (name8, vsize, rva, raw_sz, foff, chars, payload) in enumerate(secs):
        at = 0x188 + i * 40
        buf[at : at + 8] = name8
        struct.pack_into("<IIII", buf, at + 8, vsize, rva, raw_sz, foff)
        put32(buf, at + 36, chars)
        buf[foff : foff + len(payload)] = payload

    return bytes(buf), {"entry_va": entry_va, "iat_slots": iat_slots, "meta": meta}


# ---------------------------------------------------------------------------
# Group A — Pointer chasing, wide struct offsets, indexed/rodata, int/flags
# ---------------------------------------------------------------------------

def gen_ptr_chase_multi_write() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\xf3\x0f\x1e\xfa")       # endbr64
    s1 = a.emit(b"\x48\x8b\x47\x18")       # mov rax, [rdi+0x18]
    s2 = a.emit(b"\x48\x89\x50\x08")       # mov [rax+0x8], rdx
    s3 = a.emit(b"\x48\x89\x30")           # mov [rax], rsi
    s4 = a.emit(b"\xc3")                   # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "ptr_chase_multi_write",
        "file": "ptr_chase_multi_write.elf",
        "group": "A",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, s2, s3, s4],
        "expected_write_order_vas": [s2, s3],
        "expected_calls": [],
        "description": "lua_setallocf-style pointer chase with two ordered stores",
    }
    return data, spec


def gen_wide_struct_offsets() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\xf3\x0f\x1e\xfa")                            # endbr64
    s1 = a.emit(b"\x48\x63\x82" + struct.pack("<i", 0x1BEC))    # movsxd rax, dword ptr [rdx+0x1bec]
    s2 = a.emit(b"\x48\x3b\x3a")                                # cmp rdi, qword ptr [rdx]
    s3 = a.jcc("ne", "skip")                                    # jne skip
    s4 = a.emit(b"\x83\xaf" + struct.pack("<i", 0x1734) + b"\x08")      # sub dword ptr [rdi+0x1734], 8
    s5 = a.emit(b"\x66\xc1\xaf" + struct.pack("<i", 0x1730) + b"\x08")  # shr word ptr [rdi+0x1730], 8
    s6 = a.emit(b"\x48\x89\x82" + struct.pack("<i", 0x1BF0))    # mov qword ptr [rdx+0x1bf0], rax
    a.label("skip")
    s7 = a.emit(b"\xc3")                                        # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "wide_struct_offsets",
        "file": "wide_struct_offsets.elf",
        "group": "A",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, s2, s3, s4, s5, s6, s7],
        "expected_wide_offsets": ["0x1730", "0x1734", "0x1bec", "0x1bf0"],
        "expected_calls": [],
        "description": "Struct offsets >4096 with movsxd, cmp, sub dword, shr word",
    }
    return data, spec


def gen_indexed_and_rodata_table() -> tuple[bytes, dict[str, Any]]:
    rodata = b"".join(struct.pack("<I", 0x100 + i * 7) for i in range(32))
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\xf3\x0f\x1e\xfa")                            # endbr64
    s1 = a.emit(b"\x89\xf0")                                    # mov eax, esi
    s2 = a.emit(b"\x48\x98")                                    # cdqe
    s3 = a.emit(b"\x4c\x8b\x44\xc7\x10")                        # mov r8, [rdi+rax*8+0x10]
    s4 = a.emit(b"\x83\xe0\x1f")                                # and eax, 0x1f
    s5 = a.emit(b"\x8b\x0c\x85" + struct.pack("<i", ELF_RODATA_VA))  # mov ecx, dword ptr [rax*4+rodata_va]
    a.label("loop")
    s6 = a.emit(b"\x49\x01\xc8")                                # add r8, rcx
    s7 = a.emit(b"\x48\xd1\xfa")                                # sar rdx, 1
    s8 = a.jcc("ne", "loop")                                    # jne loop
    s9 = a.emit(b"\x4c\x89\xc0")                                # mov rax, r8
    s10 = a.emit(b"\xc3")                                       # ret
    data = build_stripped_elf(a.finalize(), rodata=rodata)
    spec = {
        "id": "indexed_and_rodata_table",
        "file": "indexed_and_rodata_table.elf",
        "group": "A",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10],
        "expected_calls": [],
        "description": "cdqe, scaled indexed load, masked .rodata table lookup, Wide64 sar loop",
    }
    return data, spec


def gen_int_ops_and_flags() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\x66\x90")            # xchg ax, ax
    s1 = a.emit(b"\x90")                # nop
    s2 = a.emit(b"\x48\x89\xd3")        # mov rbx, rdx
    s3 = a.emit(b"\x48\x39\xf7")        # cmp rdi, rsi
    s4 = a.emit(b"\x40\x0f\x92\xc6")    # setb sil
    s5 = a.emit(b"\x0f\x94\xc0")        # sete al
    s6 = a.emit(b"\x48\x19\xc0")        # sbb rax, rax
    s7 = a.emit(b"\x49\x0f\x45\xf0")    # cmovne rsi, r8
    s8 = a.emit(b"\x4c\x39\xc6")        # cmp rsi, r8
    s9 = a.emit(b"\x49\x0f\x4e\xc8")    # cmovle rcx, r8
    s10 = a.jcc("s", "is_neg")          # js is_neg
    s11 = a.jcc("g", "is_pos")          # jg is_pos
    s12 = a.jcc("le", "is_le")          # jle is_le
    a.label("is_pos")
    s13 = a.emit(b"\x48\x89\xf8")       # mov rax, rdi
    s14 = a.emit(b"\x48\xf7\xe3")       # mul rbx
    s15 = a.jcc("o", "err")             # jo err
    s16 = a.emit(b"\x48\x85\xdb")       # test rbx, rbx
    s17 = a.jcc("e", "err")             # je err
    s18 = a.emit(b"\x31\xd2")           # xor edx, edx
    s19 = a.emit(b"\x48\xf7\xf3")       # div rbx
    s20 = a.emit(b"\x48\xc1\xe8\x20")   # shr rax, 0x20
    s21 = a.emit(b"\x48\x01\xc8")       # add rax, rcx
    s22 = a.emit(b"\xc3")               # ret
    a.label("is_neg")
    s23 = a.emit(b"\x48\x89\xc8")       # mov rax, rcx
    s24 = a.emit(b"\xc3")               # ret
    a.label("is_le")
    s25 = a.emit(b"\x48\x89\xf0")       # mov rax, rsi
    s26 = a.emit(b"\xc3")               # ret
    a.label("err")
    s27 = a.emit(b"\x31\xc0")           # xor eax, eax
    s28 = a.emit(b"\xc3")               # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "int_ops_and_flags",
        "file": "int_ops_and_flags.elf",
        "group": "A",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [
            s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12,
            s13, s14, s15, s16, s17, s18, s19, s20, s21, s22,
            s23, s24, s25, s26, s27, s28,
        ],
        "expected_calls": [],
        "description": "setb/sete/sbb/cmovne/cmovle/jg/jle/js, shr 0x20, mul/jo/div, xchg ax,ax + nop",
    }
    return data, spec


# ---------------------------------------------------------------------------
# Group B — PLT/GOT + tail call, RIP-rel global + PLT, PE32+ Win64 IAT
# ---------------------------------------------------------------------------

def gen_elf_plt_call_and_tail() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _copy: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        s0 = a.emit(b"\xf3\x0f\x1e\xfa")            # endbr64
        s1 = a.emit(b"\x48\x85\xf6")                # test rsi, rsi
        s2 = a.jcc("ne", "do_realloc")              # jne do_realloc
        call_free = a.call_rel32(plt["free"])       # call free@plt
        s3 = a.emit(b"\x31\xc0")                    # xor eax, eax
        s4 = a.emit(b"\xc3")                        # ret
        a.label("do_realloc")
        tail_realloc = a.jmp(plt["realloc"])        # jmp realloc@plt (tail call)
        return a.finalize(), text_va, {
            "spans": [s0, s1, s2, call_free, s3, s4, tail_realloc],
            "call_free": call_free,
            "tail_realloc": tail_realloc,
        }

    data, info = build_elf_with_plt(["free", "realloc"], [], builder)
    meta = info["meta"]
    spec = {
        "id": "elf_plt_call_and_tail",
        "file": "elf_plt_call_and_tail.elf",
        "group": "B",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": info["entry_va"],
        "expected_flow": "Ready",
        "required_spans": meta["spans"],
        "expected_calls": [
            {
                "site_va": meta["call_free"],
                "target_va": info["plt_thunks"]["free"],
                "import_name": "free",
                "provenance": "external_abi_import",
                "is_tail": False,
            },
            {
                "site_va": meta["tail_realloc"],
                "target_va": info["plt_thunks"]["realloc"],
                "import_name": "realloc",
                "provenance": "external_abi_import",
                "is_tail": True,
            },
        ],
        "expected_import_names": ["free", "realloc"],
        "description": "l_alloc/zcfree pattern: branch calling free@plt and tail-jumping realloc@plt",
    }
    return data, spec


def gen_elf_rip_global_plt() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], copy_slots: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        s0 = a.emit(b"\xf3\x0f\x1e\xfa")            # endbr64
        s1 = a.emit(b"\x53")                        # push rbx
        s2 = a.emit(b"\x48\x89\xfb")                # mov rbx, rdi
        s3 = a.emit(b"\x80\x3f\x00")                # cmp byte ptr [rdi+0], 0
        s4 = a.jcc("e", "done")                     # je done
        call_strcmp = a.call_rel32(plt["strcmp"])   # call strcmp@plt
        s5 = a.emit(b"\x85\xc0")                    # test eax, eax
        s6 = a.jcc("ne", "done")                    # jne done
        s7 = a.mov_r64_rip_mem(RCX, copy_slots["stderr"])  # mov rcx, [rip+stderr]
        s8 = a.emit(b"\x48\x89\xdf")                # mov rdi, rbx
        s9 = a.emit(b"\x48\x89\xce")                # mov rsi, rcx
        call_fputs = a.call_rel32(plt["fputs"])     # call fputs@plt
        a.label("done")
        s10 = a.emit(b"\x5b")                       # pop rbx
        s11 = a.emit(b"\xc3")                       # ret
        return a.finalize(), text_va, {
            "spans": [s0, s1, s2, s3, s4, call_strcmp, s5, s6, s7, s8, s9, call_fputs, s10, s11],
            "call_strcmp": call_strcmp,
            "call_fputs": call_fputs,
        }

    data, info = build_elf_with_plt(["strcmp", "fputs"], ["stderr"], builder)
    meta = info["meta"]
    spec = {
        "id": "elf_rip_global_plt",
        "file": "elf_rip_global_plt.elf",
        "group": "B",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": info["entry_va"],
        "expected_flow": "Ready",
        "required_spans": meta["spans"],
        "expected_calls": [
            {
                "site_va": meta["call_strcmp"],
                "target_va": info["plt_thunks"]["strcmp"],
                "import_name": "strcmp",
                "provenance": "external_abi_import",
                "is_tail": False,
            },
            {
                "site_va": meta["call_fputs"],
                "target_va": info["plt_thunks"]["fputs"],
                "import_name": "fputs",
                "provenance": "external_abi_import",
                "is_tail": False,
            },
        ],
        "expected_import_names": ["strcmp", "fputs"],
        "description": "warnfon pattern: RIP-rel global pointer, cmp byte [rdi], 0, strcmp@plt & fputs@plt",
    }
    return data, spec


def gen_pe_iat_abi_call() -> tuple[bytes, dict[str, Any]]:
    def builder(entry_va: int, iat: dict[str, int]) -> tuple[bytes, dict[str, Any]]:
        a = Asm(entry_va)
        s0 = a.emit(b"\x53")                        # push rbx
        s1 = a.emit(b"\x56")                        # push rsi
        s2 = a.emit(b"\x57")                        # push rdi
        s3 = a.emit(b"\x48\x83\xec\x20")            # sub rsp, 0x20
        s4 = a.emit(b"\x48\x89\xcb")                # mov rbx, rcx
        s5 = a.emit(b"\x48\x89\xd6")                # mov rsi, rdx
        s6 = a.emit(b"\x4c\x89\xc7")                # mov rdi, r8
        call_gtc = a.call_rip_mem(iat["GetTickCount"])  # call [rip+GetTickCount]
        s7 = a.emit(b"\x89\x03")                    # mov [rbx], eax
        s8 = a.emit(b"\x48\x89\x73\x08")            # mov [rbx+8], rsi
        s9 = a.emit(b"\x48\x89\x7b\x10")            # mov [rbx+0x10], rdi
        s10 = a.emit(b"\x48\x83\xc4\x20")           # add rsp, 0x20
        s11 = a.emit(b"\x5f")                       # pop rdi
        s12 = a.emit(b"\x5e")                       # pop rsi
        s13 = a.emit(b"\x5b")                       # pop rbx
        s14 = a.emit(b"\xc3")                       # ret
        return a.finalize(), {
            "spans": [s0, s1, s2, s3, s4, s5, s6, call_gtc, s7, s8, s9, s10, s11, s12, s13, s14],
            "call_gtc": call_gtc,
        }

    data, info = build_pe_with_iat("KERNEL32.dll", ["GetTickCount"], builder)
    meta = info["meta"]
    spec = {
        "id": "pe_iat_abi_call",
        "file": "pe_iat_abi_call.pe",
        "group": "B",
        "format": "PE32+",
        "abi": "win64",
        "entry": info["entry_va"],
        "expected_flow": "Ready",
        "required_spans": meta["spans"],
        "expected_calls": [
            {
                "site_va": meta["call_gtc"],
                "target_va": info["iat_slots"]["GetTickCount"],
                "import_name": "GetTickCount",
                "provenance": "external_abi_import",
                "is_tail": False,
            },
        ],
        "expected_import_names": ["GetTickCount"],
        "description": "Win64 PE32+ IAT call preserving callee-saved rbx/rsi/rdi",
    }
    return data, spec


# ---------------------------------------------------------------------------
# Group C — IPA-RA verified summary, unverified ABI, stack spills, red zone
# ---------------------------------------------------------------------------

def gen_ipara_verified_callee() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\xf3\x0f\x1e\xfa")                # endbr64
    s1 = a.emit(b"\x41\x89\xd2")                    # mov r10d, edx
    s2 = a.emit(b"\x48\x89\xf8")                    # mov rax, rdi
    call_chk = a.call_rel32("checker")              # call internal_checker
    s3 = a.emit(b"\x44\x89\x96" + struct.pack("<i", 0xCC))  # mov [rsi+0xcc], r10d
    s4 = a.emit(b"\x44\x89\x8e" + struct.pack("<i", 0xC0))  # mov [rsi+0xc0], r9d
    s5 = a.emit(b"\x0f\xb6\xc0")                    # movzx eax, al
    s6 = a.emit(b"\xc3")                            # ret

    a.align(16)
    checker_va = a.label("checker")
    a.emit(b"\x48\x3b\x38")                         # cmp rdi, qword ptr [rax]
    a.emit(b"\x48\x0f\xa3\xc2")                     # bt rdx, rax
    a.emit(b"\x0f\x92\xc0")                         # setb al
    a.emit(b"\xc3")                                 # ret

    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "ipara_verified_callee",
        "file": "ipara_verified_callee.elf",
        "group": "C",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, s2, call_chk, s3, s4, s5, s6],
        "expected_calls": [
            {
                "site_va": call_chk,
                "target_va": checker_va,
                "import_name": None,
                "provenance": "verified_summary",
                "is_tail": False,
            },
        ],
        "description": "deflateTune pattern: volatile r10d/r9d preserved via machine-verified CallSummary",
    }
    return data, spec


def gen_callee_saved_across_unverified() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _copy: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        s0 = a.emit(b"\x55")                        # push rbp
        s1 = a.emit(b"\x53")                        # push rbx
        s2 = a.emit(b"\x48\x83\xec\x08")            # sub rsp, 8
        s3 = a.emit(b"\x48\x89\xfb")                # mov rbx, rdi
        call_opaque = a.call_rel32("opaque")        # call internal_opaque_callee
        s4 = a.emit(b"\x48\x89\xdf")                # mov rdi, rbx
        call_ext = a.call_rel32(plt["puts"])        # call puts@plt
        s5 = a.emit(b"\x48\x83\xc4\x08")            # add rsp, 8
        s6 = a.emit(b"\x5b")                        # pop rbx
        s7 = a.emit(b"\x5d")                        # pop rbp
        s8 = a.emit(b"\xc3")                        # ret

        a.align(16)
        opaque_va = a.label("opaque")
        a.emit(b"\xff\xd0")                         # call rax (forces unverified internal callee)
        a.emit(b"\xc3")                             # ret
        return a.finalize(), text_va, {
            "spans": [s0, s1, s2, s3, call_opaque, s4, call_ext, s5, s6, s7, s8],
            "call_opaque": call_opaque,
            "opaque_va": opaque_va,
            "call_ext": call_ext,
        }

    data, info = build_elf_with_plt(["puts"], [], builder)
    meta = info["meta"]
    spec = {
        "id": "callee_saved_across_unverified",
        "file": "callee_saved_across_unverified.elf",
        "group": "C",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": info["entry_va"],
        "expected_flow": "Ready",
        "required_spans": meta["spans"],
        "expected_calls": [
            {
                "site_va": meta["call_opaque"],
                "target_va": meta["opaque_va"],
                "import_name": None,
                "provenance": "unverified_internal_abi",
                "is_tail": False,
            },
            {
                "site_va": meta["call_ext"],
                "target_va": info["plt_thunks"]["puts"],
                "import_name": "puts",
                "provenance": "external_abi_import",
                "is_tail": False,
            },
        ],
        "expected_import_names": ["puts"],
        "description": "math_exp/io_output pattern: callee-saved rbx across unverified internal + PLT call",
    }
    return data, spec


def gen_stack_spill_64_and_push_args() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    # Function 1: gzdirect-style 64-bit stack spill
    s0 = a.emit(b"\x48\x83\xec\x18")                # sub rsp, 0x18
    s1 = a.emit(b"\x48\x89\x7c\x24\x08")            # mov [rsp+8], rdi
    call1 = a.call_rel32("opaque")                  # call unverified_callee
    s2 = a.emit(b"\x48\x8b\x7c\x24\x08")            # mov rdi, [rsp+8]
    s3 = a.emit(b"\x8b\x47\x40")                    # mov eax, [rdi+0x40]
    s4 = a.emit(b"\x48\x83\xc4\x18")                # add rsp, 0x18
    s5 = a.emit(b"\xc3")                            # ret

    # Function 2: deflateInit_-style push args
    a.align(16)
    fn2_va = a.label("push_args_fn")
    p0 = a.emit(b"\x48\x83\xec\x08")                # sub rsp, 8
    p1 = a.emit(b"\x51")                            # push rcx
    p2 = a.emit(b"\x52")                            # push rdx
    call2 = a.call_rel32("opaque")                  # call unverified_callee
    p3 = a.emit(b"\x48\x83\xc4\x18")                # add rsp, 0x18
    p4 = a.emit(b"\xc3")                            # ret

    a.align(16)
    opaque_va = a.label("opaque")
    a.emit(b"\xff\xd0")                             # call rax
    a.emit(b"\xc3")                                 # ret

    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "stack_spill_64_and_push_args",
        "file": "stack_spill_64_and_push_args.elf",
        "group": "C",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, call1, s2, s3, s4, s5],
        "expected_calls": [
            {
                "site_va": call1,
                "target_va": opaque_va,
                "import_name": None,
                "provenance": "unverified_internal_abi",
                "is_tail": False,
            },
        ],
        "secondary_entries": [
            {
                "name": "push_args_fn",
                "entry": fn2_va,
                "expected_flow": "Ready",
                "required_spans": [p0, p1, p2, call2, p3, p4],
                "expected_calls": [
                    {
                        "site_va": call2,
                        "target_va": opaque_va,
                        "import_name": None,
                        "provenance": "unverified_internal_abi",
                        "is_tail": False,
                    },
                ],
            }
        ],
        "description": "gzdirect 64-bit stack spill + deflateInit_ pushed stack args across unverified call",
    }
    return data, spec


def gen_redzone_spills_and_mem_xor() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    s0 = a.emit(b"\xf3\x0f\x1e\xfa")                # endbr64
    s1 = a.emit(b"\x48\x89\x7c\x24\xf8")            # mov [rsp-8], rdi
    s2 = a.emit(b"\x48\x89\x54\x24\xf0")            # mov [rsp-0x10], rdx
    s3 = a.emit(b"\x48\x83\x6c\x24\xf0\x01")        # sub qword ptr [rsp-0x10], 1
    s4 = a.emit(b"\x4c\x8b\x44\x24\xf8")            # mov r8, [rsp-8]
    s5 = a.emit(b"\x41\x8b\x40\x04")                # mov eax, [r8+4]
    s6 = a.emit(b"\x33\x07")                        # xor eax, [rdi]
    s7 = a.emit(b"\x48\xd3\xea")                    # shr rdx, cl
    s8 = a.emit(b"\x48\x01\xd0")                    # add rax, rdx
    s9 = a.emit(b"\x48\x03\x44\x24\xf0")            # add rax, [rsp-0x10]
    s10 = a.emit(b"\xc3")                           # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "redzone_spills_and_mem_xor",
        "file": "redzone_spills_and_mem_xor.elf",
        "group": "C",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Ready",
        "required_spans": [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10],
        "expected_calls": [],
        "description": "adler32/crc32 pattern: SysV red-zone 64-bit spills, xor [mem], shr rdx, cl",
    }
    return data, spec


# ---------------------------------------------------------------------------
# Group D — Strict negative / contrary soundness controls
# ---------------------------------------------------------------------------

def gen_neg_clobbered_volatile_after_abi() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _copy: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        a.emit(b"\xf3\x0f\x1e\xfa")                 # endbr64
        a.emit(b"\x41\x89\xfa")                     # mov r10d, edi
        a.call_rel32(plt["ext"])                    # call ext@plt (clobbers volatile r10d!)
        a.emit(b"\x44\x89\xd0")                     # mov eax, r10d
        a.emit(b"\xc3")                             # ret
        return a.finalize(), text_va, {}

    data, info = build_elf_with_plt(["ext"], [], builder)
    spec = {
        "id": "neg_clobbered_volatile_after_abi",
        "file": "neg_clobbered_volatile_after_abi.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": info["entry_va"],
        "expected_flow": "Partial",
        "negative_kind": "must_stay_partial",
        "description": "Reads SysV volatile r10d after external PLT call; MUST stay Partial",
    }
    return data, spec


def gen_neg_win64_volatile_clobber() -> tuple[bytes, dict[str, Any]]:
    def builder(entry_va: int, iat: dict[str, int]) -> tuple[bytes, dict[str, Any]]:
        a = Asm(entry_va)
        a.emit(b"\x48\x83\xec\x28")                 # sub rsp, 0x28
        a.emit(b"\x41\x89\xc8")                     # mov r8d, ecx
        a.call_rip_mem(iat["GetTickCount"])         # call [rip+GetTickCount] (clobbers r8d!)
        a.emit(b"\x44\x89\xc0")                     # mov eax, r8d
        a.emit(b"\x48\x83\xc4\x28")                 # add rsp, 0x28
        a.emit(b"\xc3")                             # ret
        return a.finalize(), {}

    data, info = build_pe_with_iat("KERNEL32.dll", ["GetTickCount"], builder)
    spec = {
        "id": "neg_win64_volatile_clobber",
        "file": "neg_win64_volatile_clobber.pe",
        "group": "D",
        "format": "PE32+",
        "abi": "win64",
        "entry": info["entry_va"],
        "expected_flow": "Partial",
        "negative_kind": "must_stay_partial",
        "description": "Reads Win64 volatile r8d after IAT call; MUST stay Partial",
    }
    return data, spec


def gen_neg_escaping_stack_slot() -> tuple[bytes, dict[str, Any]]:
    def builder(text_va: int, plt: dict[str, int], _copy: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        a.emit(b"\x48\x83\xec\x18")                 # sub rsp, 0x18
        store_va = a.emit(b"\x48\x89\x7c\x24\x08")  # mov [rsp+8], rdi
        a.emit(b"\x48\x8d\x7c\x24\x08")             # lea rdi, [rsp+8]  (escapes address!)
        call_va = a.call_rel32(plt["ext"])          # call ext@plt
        reload_va = a.emit(b"\x48\x8b\x44\x24\x08") # mov rax, [rsp+8]
        a.emit(b"\x48\x83\xc4\x18")                 # add rsp, 0x18
        a.emit(b"\xc3")                             # ret
        return a.finalize(), text_va, {
            "store_va": store_va,
            "call_va": call_va,
            "reload_va": reload_va,
        }

    data, info = build_elf_with_plt(["ext"], [], builder)
    meta = info["meta"]
    spec = {
        "id": "neg_escaping_stack_slot",
        "file": "neg_escaping_stack_slot.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": info["entry_va"],
        "expected_flow": "PartialOrFreshReload",
        "negative_kind": "no_stale_stack_forward",
        "store_va": meta["store_va"],
        "call_va": meta["call_va"],
        "reload_va": meta["reload_va"],
        "description": "Address of [rsp+8] escapes to ext@plt; must stay Partial or reload fresh",
    }
    return data, spec


def gen_neg_indirect_call() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    a.emit(b"\xf3\x0f\x1e\xfa")                     # endbr64
    a.emit(b"\x48\x89\xfb")                         # mov rbx, rdi
    a.emit(b"\xff\x53\x48")                         # call qword ptr [rbx+0x48]
    a.emit(b"\xff\xe0")                             # jmp rax
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "neg_indirect_call",
        "file": "neg_indirect_call.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Partial",
        "negative_kind": "must_stay_partial",
        "description": "Unresolved indirect call [rbx+0x48] and jmp rax; MUST stay Partial",
    }
    return data, spec


def gen_neg_stack_canary() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    a.emit(b"\x48\x83\xec\x18")                     # sub rsp, 0x18
    a.emit(b"\x64\x48\x8b\x04\x25\x28\x00\x00\x00") # mov rax, qword ptr fs:[0x28]
    a.emit(b"\x48\x89\x44\x24\x08")                 # mov [rsp+8], rax
    a.emit(b"\x31\xc0")                             # xor eax, eax
    a.emit(b"\x48\x83\xc4\x18")                     # add rsp, 0x18
    a.emit(b"\xc3")                                 # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "neg_stack_canary",
        "file": "neg_stack_canary.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Partial",
        "negative_kind": "must_stay_partial",
        "description": "Reads stack canary fs:[0x28]; MUST stay Partial",
    }
    return data, spec


def gen_neg_null_trap() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    a.emit(b"\x48\x89\x0c\x25\x00\x00\x00\x00")     # mov qword ptr [0], rcx
    a.emit(b"\x0f\x0b")                             # ud2
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "neg_null_trap",
        "file": "neg_null_trap.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "Partial",
        "negative_kind": "must_stay_partial",
        "description": "Null pointer trap mov [0], rcx; ud2; MUST stay Partial",
    }
    return data, spec


def gen_neg_alias_store_no_stale_load() -> tuple[bytes, dict[str, Any]]:
    a = Asm(ELF_TEXT_VA)
    load1_va = a.emit(b"\x8b\x07")                  # mov eax, [rdi]
    store_va = a.emit(b"\x89\x16")                  # mov [rsi], edx
    load2_va = a.emit(b"\x8b\x0f")                  # mov ecx, [rdi]
    add_va = a.emit(b"\x01\xc8")                    # add eax, ecx
    ret_va = a.emit(b"\xc3")                        # ret
    data = build_stripped_elf(a.finalize())
    spec = {
        "id": "neg_alias_store_no_stale_load",
        "file": "neg_alias_store_no_stale_load.elf",
        "group": "D",
        "format": "ELF64",
        "abi": "sysv_amd64",
        "entry": ELF_TEXT_VA,
        "expected_flow": "PartialOrNoAliasCse",
        "negative_kind": "no_alias_cse",
        "load1_va": load1_va,
        "store_va": store_va,
        "load2_va": load2_va,
        "required_spans_if_ready": [load1_va, store_va, load2_va, add_va, ret_va],
        "description": "Potential rdi/rsi alias across store: must NOT fold second load [rdi] to first",
    }
    return data, spec


GENERATORS = [
    gen_ptr_chase_multi_write,
    gen_wide_struct_offsets,
    gen_indexed_and_rodata_table,
    gen_int_ops_and_flags,
    gen_elf_plt_call_and_tail,
    gen_elf_rip_global_plt,
    gen_pe_iat_abi_call,
    gen_ipara_verified_callee,
    gen_callee_saved_across_unverified,
    gen_stack_spill_64_and_push_args,
    gen_redzone_spills_and_mem_xor,
    gen_neg_clobbered_volatile_after_abi,
    gen_neg_win64_volatile_clobber,
    gen_neg_escaping_stack_slot,
    gen_neg_indirect_call,
    gen_neg_stack_canary,
    gen_neg_null_trap,
    gen_neg_alias_store_no_stale_load,
]


def generate_all(out_dir: Path, reference_path: Path | None = None) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    fixtures: list[dict[str, Any]] = []
    for gen in GENERATORS:
        blob, spec = gen()
        path = out_dir / spec["file"]
        path.write_bytes(blob)
        spec["size"] = len(blob)
        spec["sha256"] = hashlib.sha256(blob).hexdigest()
        fixtures.append(spec)

    manifest = {
        "schema": "revium.r418_bridge.reference.v1",
        "fixture_count": len(fixtures),
        "fixtures": fixtures,
    }
    if reference_path is not None:
        reference_path.parent.mkdir(parents=True, exist_ok=True)
        reference_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate 18 passive R4.18 Coverage Bridge fixtures.")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    ap.add_argument("--write-reference", action="store_true")
    ap.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = ap.parse_args()

    ref_path = args.reference if args.write_reference else None
    manifest = generate_all(args.out_dir, ref_path)
    print(f"Generated {manifest['fixture_count']} fixtures in {args.out_dir}")
    if ref_path is not None:
        print(f"Wrote reference manifest to {ref_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
