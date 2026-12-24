#!/usr/bin/env python3
"""Deterministic generator for R4.18.4 diagnostic & P01-P09 regression fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds clean, passive, non-executed ELF64 and PE32+ x86-64 binaries into
`--out-dir` (default: `target/r4184-fixtures/`), and optionally writes frozen
ground-truth expectations to `evaluation/r4184/reference.json` when
`--write-reference` is supplied.

Control groups:
  1. diag_masked_opaque             — --local masks internal callee & opaque cpuid VA
  2. diag_nonreturn_and_returning   — __stack_chk_fail@plt fallthrough + returning control
  3. diag_unresolved_and_direct     — jmp rax (summary.site=None) + direct Ready leaf
  4. p01_p02_coordinates_and_names  — file vs .bss zero-fill, duplicate leaf names, stripped twin
  5. p03_p06_project_durability     — durable import/note/edit/export/backup/undo/re-import
  6. p04_p05_structure_and_pe       — ELF bidirectional xrefs + gaps, stripped PE32+ navigation
  7. p07_p08_semantics_and_types    — 32-bit field read + reversible type edits; opaque mix
  8. p09_mcp_parity                 — repeatable stdio MCP parity target (non-AI-agent check)
  9. cache_and_budget_controls      — corrupt huge-PT_LOAD ELF + clean cache target
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r4184-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r4184/reference.json")

ELF_BASE_VA = 0x400000
ELF_TEXT_VA = ELF_BASE_VA + 0x1000
ELF_RODATA_VA = ELF_BASE_VA + 0x2000
ELF_DATA_VA = ELF_BASE_VA + 0x3000

PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400
PE_RDATA_RVA = 0x2000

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
STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000

EXPECTED_ANALYSIS_VERSION = 14


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def put32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFF_FFFF)


def put64(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<Q", buf, off, val & 0xFFFF_FFFF_FFFF_FFFF)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def pack_strtab(names: list[str]) -> tuple[bytes, dict[str, int]]:
    out = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for name in names:
        if name not in offsets:
            offsets[name] = len(out)
            out.extend(name.encode("ascii") + b"\x00")
    return bytes(out), offsets


def cet_plt_thunk(thunk_va: int, slot_va: int) -> bytes:
    """CET .plt.sec thunk: endbr64; jmp [rip+disp32]; nop4."""
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


class Asm:
    """Tiny deterministic x86-64 emitter with PC-relative label fixups."""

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


def build_elf(
    code: bytes,
    *,
    rodata: bytes = b"",
    data_bytes: bytes = b"",
    bss_size: int = 0,
    symbols: list[tuple[str, int, int, int, int]] | None = None,
    entry_va: int = ELF_TEXT_VA,
) -> bytes:
    """Build a minimal valid ELF64 binary.

    `symbols` entries are `(name, va, size, shndx, st_info)`.
    `shndx == 1` is `.text`, `2` is `.rodata`, `3` is `.data`/`.bss`.
    """
    code_file = 0x1000
    rodata_file = 0x2000
    data_file = 0x3000

    phdrs: list[tuple[int, int, int, int, int, int]] = [
        (PT_LOAD, PF_R | PF_X, code_file, ELF_TEXT_VA, len(code), max(len(code), 1)),
    ]
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = [
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, ELF_TEXT_VA, code_file, len(code), 0, 0, 16, 0),
    ]
    blobs: list[tuple[int, bytes]] = [(code_file, code)]
    cur_file = code_file + align_up(max(len(code), 1), 0x1000)

    if rodata:
        assert cur_file <= rodata_file
        phdrs.append((PT_LOAD, PF_R, rodata_file, ELF_RODATA_VA, len(rodata), len(rodata)))
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, ELF_RODATA_VA, rodata_file, len(rodata), 0, 0, 16, 0))
        blobs.append((rodata_file, rodata))
        cur_file = rodata_file + align_up(len(rodata), 0x1000)

    if data_bytes or bss_size > 0:
        assert cur_file <= data_file
        p_filesz = len(data_bytes)
        p_memsz = len(data_bytes) + bss_size
        phdrs.append((PT_LOAD, PF_R | PF_W, data_file, ELF_DATA_VA, p_filesz, p_memsz))
        if data_bytes:
            sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, ELF_DATA_VA, data_file, len(data_bytes), 0, 0, 8, 0))
            blobs.append((data_file, data_bytes))
        if bss_size > 0:
            bss_va = ELF_DATA_VA + len(data_bytes)
            sections.append((".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, bss_va, data_file + len(data_bytes), bss_size, 0, 0, 8, 0))
        cur_file = data_file + align_up(max(len(data_bytes), 1), 0x1000)

    if symbols:
        strtab, str_off = pack_strtab([name for name, *_ in symbols])
        symtab = bytearray(24)  # STN_UNDEF
        for name, va, size, shndx, st_info in symbols:
            symtab.extend(struct.pack("<IBBHQQ", str_off[name], st_info, 0, shndx, va, size))
        sym_file = cur_file
        str_file = sym_file + align_up(len(symtab), 16)
        sym_idx = len(sections) + 1
        str_idx = sym_idx + 1
        sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(symtab), str_idx, 1, 8, 24))
        sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(strtab), 0, 0, 1, 0))
        blobs.append((sym_file, bytes(symtab)))
        blobs.append((str_file, strtab))
        cur_file = str_file + align_up(len(strtab), 16)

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
    code_builder: Any,
    *,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    """Build a stripped ELF64 with valid .dynsym/.dynstr/.dynamic/.rela.plt/.plt.sec/.got.plt."""
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    rx_file, rx_va = 0x2000, ELF_BASE_VA + 0x2000
    rw_file, rw_va = 0x3000, ELF_BASE_VA + 0x3000

    plt_sec_va = rx_va
    text_va = rx_va + 0x100
    dynamic_va = rw_va
    got_plt_va = rw_va + 0x100

    plt_slots: dict[str, int] = {}
    plt_thunks: dict[str, int] = {}
    plt_sec = bytearray()
    for i, name in enumerate(plt_names):
        slot_va = got_plt_va + 24 + i * 8
        thunk_va = plt_sec_va + i * 16
        plt_slots[name] = slot_va
        plt_thunks[name] = thunk_va
        plt_sec.extend(cet_plt_thunk(thunk_va, slot_va))

    code, entry_va, meta = code_builder(text_va, plt_thunks)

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

    ro_blob = bytearray()
    dynsym_off = 0
    ro_blob.extend(dynsym)
    dynstr_off = len(ro_blob)
    ro_blob.extend(dynstr)
    ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
    rela_plt_off = len(ro_blob)
    ro_blob.extend(rela_plt)

    dynsym_va = ro_va + dynsym_off
    dynstr_va = ro_va + dynstr_off
    rela_plt_va = ro_va + rela_plt_off

    dyn_entries: list[tuple[int, int]] = [(DT_NEEDED, dstr_off[lib]) for lib in needed]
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
    dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    rw_size = (got_plt_va - rw_va) + 8 * (3 + len(plt_names))
    rw_blob = bytearray(rw_size)
    rw_blob[0 : len(dynamic_bytes)] = dynamic_bytes

    sec_names = [".dynsym", ".dynstr", ".rela.plt", ".plt.sec", ".text", ".dynamic", ".got.plt", ".shstrtab"]
    shstr, sh_map = pack_strtab(sec_names)

    rx_size = 0x100 + len(code)
    shstr_file = align_up(rw_file + len(rw_blob), 8)
    shoff = align_up(shstr_file + len(shstr), 8)

    shdrs = [
        (".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_va, ro_file + dynsym_off, len(dynsym), 2, 1, 8, 24),
        (".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_va, ro_file + dynstr_off, len(dynstr), 0, 0, 1, 0),
        (".rela.plt", SHT_RELA, SHF_ALLOC, rela_plt_va, ro_file + rela_plt_off, len(rela_plt), 1, 7, 8, 24),
        (".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16),
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file + 0x100, len(code), 0, 0, 16, 0),
        (".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file, len(dynamic_bytes), 2, 0, 8, 16),
        (".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), 8 * (3 + len(plt_names)), 0, 0, 8, 8),
        (".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0),
    ]
    shnum = len(shdrs) + 1
    total = shoff + shnum * 64
    buf = bytearray(total)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, entry_va)
    put64(buf, 32, 64)
    put64(buf, 40, shoff)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 4, 64, shnum, 8)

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

    return bytes(buf), {"plt_thunks": plt_thunks, "plt_slots": plt_slots, "entry_va": entry_va, "meta": meta}


def build_stripped_pe(code: bytes, *, rodata: bytes = b"") -> bytes:
    """Minimal stripped PE32+ x86-64 executable (zero symbols, zero imports)."""
    text_raw = align_up(max(len(code), 0x200), 0x200)
    rodata_raw = align_up(max(len(rodata), 0x200), 0x200) if rodata else 0
    num_secs = 2 if rodata else 1
    size_of_image = align_up((PE_RDATA_RVA + rodata_raw) if rodata else (PE_TEXT_RVA + text_raw), 0x1000)
    total = PE_TEXT_FILE + text_raw + rodata_raw

    buf = bytearray(total)
    buf[0:2] = b"MZ"
    put32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, IMAGE_FILE_MACHINE_AMD64, num_secs)
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    put32(buf, 0x9C, text_raw)
    put32(buf, 0xA8, PE_TEXT_RVA)
    put32(buf, 0xAC, PE_TEXT_RVA)
    put64(buf, 0xB0, PE_IMAGE_BASE)
    put32(buf, 0xB8, 0x1000)
    put32(buf, 0xBC, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    put32(buf, 0xD0, size_of_image)
    put32(buf, 0xD4, PE_TEXT_FILE)
    struct.pack_into("<H", buf, 0xDC, 3)
    put64(buf, 0xE0, 0x10_0000)
    put64(buf, 0xE8, 0x1000)
    put64(buf, 0xF0, 0x10_0000)
    put64(buf, 0xF8, 0x1000)
    put32(buf, 0x104, 16)

    secs = [
        (b".text\x00\x00\x00", max(len(code), 16), PE_TEXT_RVA, text_raw, PE_TEXT_FILE, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, code),
    ]
    if rodata:
        secs.append((b".rdata\x00\x00", len(rodata), PE_RDATA_RVA, rodata_raw, PE_TEXT_FILE + text_raw, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ, rodata))

    for i, (name8, vsize, rva, raw_sz, foff, chars, payload) in enumerate(secs):
        at = 0x188 + i * 40
        buf[at : at + 8] = name8
        struct.pack_into("<IIII", buf, at + 8, vsize, rva, raw_sz, foff)
        put32(buf, at + 36, chars)
        buf[foff : foff + len(payload)] = payload
    return bytes(buf)


def build_corrupt_huge_ptload(path: Path) -> dict[str, Any]:
    """Corrupt ELF64 claiming an 80 MiB PT_LOAD segment past an 8 KiB EOF."""
    buf = bytearray(0x2000)
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", buf, 16, ET_EXEC, EM_X86_64, EV_CURRENT)
    put64(buf, 24, ELF_TEXT_VA)
    put64(buf, 32, 64)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 1, 64, 0, 0)
    elf_phdr(buf, 0, PT_LOAD, PF_R | PF_X, 0x1000, ELF_TEXT_VA, 0x5000000, 0x5000000)
    buf[0x1000:0x1006] = bytes([0x89, 0xF8, 0x83, 0xC0, 0x07, 0xC3])
    path.write_bytes(buf)
    return {"file": path.name, "size": len(buf), "sha256": sha256_bytes(bytes(buf)), "expect_error": True}


# ---------------------------------------------------------------------------
# Individual fixture builders for groups 1..9
# ---------------------------------------------------------------------------

def gen_diag_masked_opaque(out_dir: Path) -> dict[str, Any]:
    """Stripped ELF64 where caller invokes an opaque callee and executes cpuid at `opaque_va`."""
    a = Asm(ELF_TEXT_VA)
    caller_va = a.label("caller")
    a.emit(b"\x89\xf8")                     # mov eax, edi
    a.call_rel32("callee_opaque")           # call callee_opaque (masked by --local)
    opaque_va = a.emit(b"\x0f\xa2")         # cpuid (opaque effect at exact VA)
    a.emit(b"\xc3")                         # ret
    a.align(16)
    callee_va = a.label("callee_opaque")
    a.emit(b"\x0f\x31")                     # rdtsc
    a.emit(b"\xc3")                         # ret

    data = build_elf(a.finalize(), entry_va=caller_va)
    path = out_dir / "diag_masked_opaque.elf"
    path.write_bytes(data)
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        "caller_va": caller_va,
        "callee_va": callee_va,
        "opaque_va": opaque_va,
        "expected_flow": "Partial",
        "expected_first_reason": "local listing only, callees not expanded",
        "expected_first_site": None,
        "expected_abi_site": opaque_va,
    }


def gen_diag_nonreturn_and_returning(out_dir: Path) -> dict[str, Any]:
    """Stripped ELF64 with __stack_chk_fail@plt fallthrough & returning helper_ret@plt control."""
    def builder(text_va: int, plt: dict[str, int]) -> tuple[bytes, int, dict[str, Any]]:
        a = Asm(text_va)
        caller_nonret = a.label("caller_nonret")
        a.emit(b"\x53")                                     # push rbx
        call_chk = a.call_rel32(plt["__stack_chk_fail"])    # call __stack_chk_fail@plt (no pop rbx!)
        neighbor_va = a.label("neighbor_fn")
        a.emit(b"\xb8\x01\x00\x00\x00")                     # mov eax, 1
        neighbor_ret_va = a.emit(b"\xc3")                   # ret (frame unbalanced here!)
        a.align(16)
        caller_returning = a.label("caller_returning")
        a.emit(b"\x53")                                     # push rbx
        a.emit(b"\x89\xfb")                                 # mov ebx, edi
        call_helper = a.call_rel32(plt["helper_ret"])       # call helper_ret@plt
        a.emit(b"\x01\xd8")                                 # add eax, ebx
        a.emit(b"\x5b")                                     # pop rbx
        returning_ret_va = a.emit(b"\xc3")                  # ret
        return a.finalize(), caller_nonret, {
            "caller_nonret_va": caller_nonret,
            "call_chk_va": call_chk,
            "neighbor_va": neighbor_va,
            "neighbor_ret_va": neighbor_ret_va,
            "caller_returning_va": caller_returning,
            "call_helper_va": call_helper,
            "returning_ret_va": returning_ret_va,
        }

    data, info = build_elf_with_plt(["__stack_chk_fail", "helper_ret"], builder)
    path = out_dir / "diag_nonreturn_and_returning.elf"
    path.write_bytes(data)
    meta = info["meta"]
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        "plt_thunks": info["plt_thunks"],
        **meta,
        "nonreturn_expected_flow": "Partial",
        "nonreturn_expected_abi_site": meta["neighbor_ret_va"],
        "returning_expected_flow": "Ready",
        "returning_expected_resolved_by": "abi_calls",
    }


def gen_diag_unresolved_and_direct(out_dir: Path) -> dict[str, Any]:
    """Stripped ELF64 with indirect jmp rax (site preserved, summary.site=None) and direct Ready leaf."""
    a = Asm(ELF_TEXT_VA)
    indirect_va = a.label("indirect_jmp_fn")
    jmp_va = a.emit(b"\xff\xe0")            # jmp rax
    a.align(16)
    direct_va = a.label("direct_ready_fn")
    a.emit(b"\x89\xf8")                     # mov eax, edi
    a.emit(b"\x83\xc0\x07")                 # add eax, 7
    a.emit(b"\xc3")                         # ret

    data = build_elf(a.finalize(), entry_va=direct_va)
    path = out_dir / "diag_unresolved_and_direct.elf"
    path.write_bytes(data)
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        "indirect_va": indirect_va,
        "jmp_va": jmp_va,
        "direct_va": direct_va,
        "direct_add_imm": 7,
        "direct_expected_flow": "Ready",
        "direct_expected_resolved_by": "direct",
        "indirect_expected_flow": "Partial",
        "indirect_expected_summary_reason": "no direct calls to summarize",
        "indirect_expected_summary_site": None,
        "indirect_expected_abi_site": jmp_va,
    }


def gen_p01_p02_coordinates_and_names(out_dir: Path) -> dict[str, Any]:
    """ELF64 pair (symtab + stripped twin) with file-backed .rodata, zero-filled .bss, duplicate leaf names."""
    a = Asm(ELF_TEXT_VA)
    fn_a = a.label("ns_a_helper")
    a.emit(b"\x89\xf8\x83\xc0\x03\xc3")     # mov eax, edi; add eax, 3; ret (6 bytes)
    a.align(16)
    fn_b = a.label("ns_b_helper")
    a.emit(b"\x89\xf8\x83\xc0\x05\xc3")     # mov eax, edi; add eax, 5; ret (6 bytes)
    code = a.finalize()

    rodata = struct.pack("<I", 40) + b"REV4184-RODATA\x00"
    data_bytes = struct.pack("<Q", 0x1122334455667788)
    bss_size = 0x100
    bss_va = ELF_DATA_VA + len(data_bytes)

    symbols = [
        ("ns_a::helper", fn_a, 6, 1, (STB_GLOBAL << 4) | STT_FUNC),
        ("ns_b::helper", fn_b, 6, 1, (STB_GLOBAL << 4) | STT_FUNC),
        ("ro_field_40", ELF_RODATA_VA, 4, 2, (STB_GLOBAL << 4) | STT_OBJECT),
    ]
    named_bytes = build_elf(code, rodata=rodata, data_bytes=data_bytes, bss_size=bss_size, symbols=symbols, entry_va=fn_a)
    stripped_bytes = build_elf(code, rodata=rodata, data_bytes=data_bytes, bss_size=bss_size, symbols=None, entry_va=fn_a)

    named_path = out_dir / "p01_p02_named.elf"
    stripped_path = out_dir / "p01_p02_stripped.elf"
    named_path.write_bytes(named_bytes)
    stripped_path.write_bytes(stripped_bytes)
    return {
        "named_file": named_path.name,
        "named_sha256": sha256_bytes(named_bytes),
        "stripped_file": stripped_path.name,
        "stripped_sha256": sha256_bytes(stripped_bytes),
        "code_va": fn_a,
        "code_file_offset": 0x1000,
        "rodata_va": ELF_RODATA_VA,
        "rodata_field_value": 40,
        "data_va": ELF_DATA_VA,
        "bss_va": bss_va,
        "bss_size": bss_size,
        "duplicate_leaf": "helper",
        "qualified_names": ["ns_a::helper", "ns_b::helper"],
        "symbol_vas": {"ns_a::helper": fn_a, "ns_b::helper": fn_b},
    }


def gen_p04_p05_structure_and_pe(out_dir: Path) -> dict[str, Any]:
    """ELF64 with caller->callee + unresolved jmp rax, plus stripped PE32+ x86-64."""
    a = Asm(ELF_TEXT_VA)
    caller_va = a.label("caller")
    a.emit(b"\x85\xff")                     # test edi, edi
    a.jcc_short("e", "unresolved_arm")      # je unresolved_arm
    call_site_va = a.call_rel32("callee")   # call callee
    a.emit(b"\xc3")                         # ret
    a.label("unresolved_arm")
    gap_va = a.emit(b"\xff\xe0")            # jmp rax (unresolved)
    a.align(16)
    callee_va = a.label("callee")
    a.emit(b"\x89\xf8\x83\xc0\x09\xc3")     # mov eax, edi; add eax, 9; ret
    elf_bytes = build_elf(
        a.finalize(),
        symbols=[
            ("caller", caller_va, 16, 1, (STB_GLOBAL << 4) | STT_FUNC),
            ("callee", callee_va, 6, 1, (STB_GLOBAL << 4) | STT_FUNC),
        ],
        entry_va=caller_va,
    )
    elf_path = out_dir / "p04_structure_xrefs.elf"
    elf_path.write_bytes(elf_bytes)

    # Stripped PE32+ x86-64: ecx + 0x19; ret
    pe_code = bytes([0x89, 0xC8, 0x83, 0xC0, 0x19, 0xC3])
    pe_bytes = build_stripped_pe(pe_code)
    pe_path = out_dir / "p05_stripped.exe"
    pe_path.write_bytes(pe_bytes)
    return {
        "elf_file": elf_path.name,
        "elf_sha256": sha256_bytes(elf_bytes),
        "caller_va": caller_va,
        "call_site_va": call_site_va,
        "callee_va": callee_va,
        "gap_va": gap_va,
        "pe_file": pe_path.name,
        "pe_sha256": sha256_bytes(pe_bytes),
        "pe_entry_va": PE_IMAGE_BASE + PE_TEXT_RVA,
        "pe_add_imm": 0x19,
    }


def gen_p07_p08_semantics_and_types(out_dir: Path) -> dict[str, Any]:
    """ELF64 with P07 32-bit field read + arithmetic, and P08 arithmetic next to cpuid."""
    a = Asm(ELF_TEXT_VA)
    p07_va = a.label("field_read_add")
    a.emit(b"\x8b\x07")                     # mov eax, dword ptr [rdi]
    a.emit(b"\x83\xc0\x28")                 # add eax, 40
    a.emit(b"\xc3")                         # ret
    a.align(16)
    p07_ambig_va = a.label("ambig_layout")
    a.emit(b"\x8b\x07")                     # mov eax, dword ptr [rdi]
    a.emit(b"\x8b\x57\x04")                 # mov edx, dword ptr [rdi+4]
    a.emit(b"\x01\xd0")                     # add eax, edx
    a.emit(b"\xc3")                         # ret
    a.align(16)
    p08_va = a.label("arith_with_cpuid")
    a.emit(b"\x89\xf8")                     # mov eax, edi
    a.emit(b"\x83\xc0\x05")                 # add eax, 5
    p08_opaque_va = a.emit(b"\x0f\xa2")     # cpuid
    a.emit(b"\xc3")                         # ret
    data = build_elf(a.finalize(), entry_va=p07_va)
    path = out_dir / "p07_p08_semantics_types.elf"
    path.write_bytes(data)
    return {
        "file": path.name,
        "sha256": sha256_bytes(data),
        "p07_field_va": p07_va,
        "p07_add_imm": 40,
        "p07_vectors": [
            {"rdi_word0": 0, "expected": 40},
            {"rdi_word0": 12, "expected": 52},
            {"rdi_word0": 0xFFFF_FFFE, "expected": 38},
        ],
        "p07_ambig_va": p07_ambig_va,
        "p08_va": p08_va,
        "p08_opaque_va": p08_opaque_va,
    }


def generate_all(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    g1 = gen_diag_masked_opaque(out_dir)
    g2 = gen_diag_nonreturn_and_returning(out_dir)
    g3 = gen_diag_unresolved_and_direct(out_dir)
    g4 = gen_p01_p02_coordinates_and_names(out_dir)
    g6 = gen_p04_p05_structure_and_pe(out_dir)
    g7 = gen_p07_p08_semantics_and_types(out_dir)
    g9_corrupt = build_corrupt_huge_ptload(out_dir / "corrupt_huge_ptload.elf")

    return {
        "suite": "r4.18.4",
        "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
        "budgets": {
            "corrupt_reject_max_ms": 5000.0,
            "corrupt_reject_max_rss_mib": 128.0,
            "query_max_ms": 10000.0,
        },
        "groups": {
            "diag_masked_opaque": g1,
            "diag_nonreturn_and_returning_pair": g2,
            "diag_unresolved_and_direct": g3,
            "p01_p02_coordinates_and_names": g4,
            "p03_p06_project_durability_and_edits": {
                "fixture_file": g3["file"],
                "va": g3["direct_va"],
                "expected_add_imm": g3["direct_add_imm"],
            },
            "p04_p05_structure_and_pe": g6,
            "p07_p08_semantics_and_types": g7,
            "p09_mcp_parity": {
                "fixture_file": g3["file"],
                "va": g3["direct_va"],
                "expected_add_imm": g3["direct_add_imm"],
            },
            "cache_and_budget_controls": {
                "fixture_file": g3["file"],
                "va": g3["direct_va"],
                "expected_schema_version": 5,
                "expected_analysis_version": EXPECTED_ANALYSIS_VERSION,
                "stale_analysis_version": 13,
                "corrupt_elf": g9_corrupt,
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic R4.18.4 fixtures.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    ref = generate_all(args.out_dir)
    if args.write_reference:
        args.reference.parent.mkdir(parents=True, exist_ok=True)
        args.reference.write_text(json.dumps(ref, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.reference}")
    print(f"Generated R4.18.4 fixtures in {args.out_dir} ({len(ref['groups'])} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
