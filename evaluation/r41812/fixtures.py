#!/usr/bin/env python3
"""Deterministic generator for R4.18.12 ("Selected function first") blind controls.

Pure Python 3 stdlib — zero external packages, zero compilers/assemblers required.
Builds passive, owned, synthetic, non-executed ELF64 SysV and PE32+ Win64 binaries
into `--out-dir` (default: `target/r41812-fixtures/`), and optionally writes frozen
ground-truth metadata to `evaluation/r41812/reference.json` with `--write-reference`.

Control groups (10 synthetic offline groups + optional guarded real-corpus check):
  1. root_above_large_callees          — higher-VA root above 3x100-insn callees (>256 rows)
  2. below_entry_loop_and_cold_split   — lower-VA loop back-edge + lower/higher .cold fragments
  3. shared_block_ownership            — shared tail block owned by both root and callee
  4. missing_entry_fail_closed         — unmapped/non-exec/mid-insn/absent-entry fail-closed
  5. budget_stop_no_fake_va            — --max-blocks/--max-insns stop with no synthetic root VA
  6. import_slot_unresolved_runtime    — verified PLT/IAT slot coexisting with unresolved call r8
  7. known_abi_stop_citation           — ABI stop missed in R4.18.11 --local + starved variant
  8. ready_batch_cache_reconciliation  — Ready preservation, decompile-all fwd/rev, cache & edit overlay
  9. negative_tamper_and_snapshot_iso  — forged ownership, notice-as-evidence, cross-snapshot checks
  10. mcp_pagination_parents_scope     — live stdio MCP limit=100 pagination, cross-page parents & scope
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r41812-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r41812/reference.json")

SCHEMA_DECOMPILE_ALL = "revium.decompile_all/1"
SCHEMA_VIEW = "revium.view/1"
MIN_ANALYSIS_VERSION = 21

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

STB_LOCAL = 0
STB_GLOBAL = 1
STT_FUNC = 2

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


def _hex(va: int) -> str:
    return f"0x{va:x}"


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

    def pad_to(self, target_va: int, fill: bytes = b"\x90") -> None:
        cur = self.va()
        if target_va < cur:
            raise ValueError(f"pad_to({target_va:#x}) behind current VA {cur:#x}")
        self.buf.extend(fill * (target_va - cur))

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

    def call_rip(self, slot_va: int) -> int:
        return self._rel(b"\xff\x15", slot_va, 4)

    def jmp_rel32(self, target: str | int) -> int:
        return self._rel(b"\xe9", target, 4)

    def jmp_short(self, target: str | int) -> int:
        return self._rel(b"\xeb", target, 1)

    def jcc_short(self, cc: str, target: str | int) -> int:
        ops = {
            "e": b"\x74", "ne": b"\x75",
            "b": b"\x72", "ae": b"\x73",
            "be": b"\x76", "a": b"\x77",
            "s": b"\x78", "ns": b"\x79",
            "l": b"\x7c", "ge": b"\x7d",
            "le": b"\x7e", "g": b"\x7f",
        }
        return self._rel(ops[cc], target, 1)

    def jcc_near(self, cc: str, target: str | int) -> int:
        ops = {
            "e": b"\x0f\x84", "ne": b"\x0f\x85",
            "b": b"\x0f\x82", "ae": b"\x0f\x83",
            "be": b"\x0f\x86", "a": b"\x0f\x87",
            "s": b"\x0f\x88", "ns": b"\x0f\x89",
            "l": b"\x0f\x8c", "ge": b"\x0f\x8d",
            "le": b"\x0f\x8e", "g": b"\x0f\x8f",
        }
        return self._rel(ops[cc], target, 4)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x3d", target_va, 4)

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x0d", target_va, 4)

    def mov_eax_rip(self, target_va: int) -> int:
        return self._rel(b"\x8b\x05", target_va, 4)

    def mov_eax_imm(self, imm: int) -> int:
        return self.emit(b"\xb8" + struct.pack("<I", u32(imm)))

    def add_eax_imm8(self, imm: int) -> int:
        return self.emit(b"\x83\xc0" + struct.pack("<b", imm))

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


def emit_padding_alu_callee(a: Asm, name: str, count: int, *, sysv: bool) -> tuple[int, int]:
    """Emit a deterministic `count`-instruction pure-ALU callee + ret."""
    start = a.label(name)
    a.emit(b"\x89\xf8" if sysv else b"\x89\xc8")  # mov eax, edi/ecx
    for i in range(count - 2):
        # Alternate add/xor/lea to stay clearly modeled & distinct per instruction
        if i % 3 == 0:
            a.add_eax_imm8((i % 7) + 1)
        elif i % 3 == 1:
            a.emit(b"\x35" + struct.pack("<I", u32(0x13 + i)))  # xor eax, imm32
        else:
            a.emit(b"\x8d\x40" + struct.pack("<b", (i % 5) + 1))  # lea eax, [rax + k]
    a.emit(b"\xc3")  # ret
    return start, a.va() - start


def build_elf_image(
    *,
    plt_names: list[str] | None = None,
    rodata_payload: bytes = b"",
    data_payload: bytes = b"",
    code_builder: Any,
    rx_span: int = 0x2000,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    plt_names = plt_names or []
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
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
    code, entry_va, fdes, symbols, meta = code_builder(text_va, plt_thunks, rodata_va, data_va)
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
    imports: list[tuple[str, list[str]]] | None = None,
    rdata_payload: bytes = b"",
    code_builder: Any,
    text_span: int = 0x2000,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    imports = imports or []
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + text_span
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
    assert align_up(text_vsize, 0x1000) <= text_span, f".text exceeded {text_span:#x}: {text_vsize:#x}"

    rdata = bytearray(rdata_payload)
    directories: dict[int, tuple[int, int]] = {}

    if with_pdata and pdata_vas:
        pad = align_up(len(rdata), 4) - len(rdata)
        rdata.extend(b"\x00" * pad)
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

    return bytes(buf), {"rdata_va": rdata_va, "iat_slots": iat_slots, "entry_va": entry_va, "meta": meta}


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


# ---------------------------------------------------------------------------
# Fixture Builders
# ---------------------------------------------------------------------------

def build_r1_root_above_callees(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """3x100-insn lower-VA callees (>300 rows) + higher-VA Partial root + Ready control."""
    ro_str = b"r41812-r1\x00\x00\x00\x00\x00\x00\x00"

    def code_fn(text_va: int, _plt_or_iat: dict[str, int], ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []
        callee_names: list[str] = []
        for idx in range(3):
            cname = f"callee_lo_{idx}"
            callee_names.append(cname)
            s, sz = emit_padding_alu_callee(a, cname, 100, sysv=sysv)
            fns.append((cname, s, sz))

        # Place root cleanly above all 3 lower-VA callees
        a.pad_to(align_up(a.va() + 0x40, 0x100))
        s = a.label("root_starved")
        if not sysv:
            a.emit(b"\x48\x83\xec\x28")  # sub rsp, 0x28
        a.call_rel32("callee_lo_0")
        a.add_eax_imm8(1)
        a.call_rel32("callee_lo_1")
        a.add_eax_imm8(2)
        a.call_rel32("callee_lo_2")
        a.emit(b"\x8d\x04\x37" if sysv else b"\x8d\x04\x11")  # lea eax, [rdi+rsi] / [rcx+rdx]
        a.add_eax_imm8(7)
        cpuid_va = a.emit(b"\x0f\xa2")  # cpuid (opaque barrier -> Partial)
        if not sysv:
            a.emit(b"\x48\x83\xc4\x28")  # add rsp, 0x28
        a.emit(b"\xc3")
        _end_fn(a, "root_starved", s, fns)

        # Standalone Ready control for preservation check
        s = a.label("root_ready_ctrl")
        a.emit(b"\x8d\x04\x37" if sysv else b"\x8d\x04\x11")
        a.add_eax_imm8(5)
        a.emit(b"\xc3")
        _end_fn(a, "root_ready_ctrl", s, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "callee_names": callee_names,
            "root_name": "root_starved",
            "ready_name": "root_ready_ctrl",
            "barrier_va": cpuid_va,
            "barrier_va_hex": _hex(cpuid_va),
            "rodata_va_hex": _hex(ro_va),
        }
        if sysv:
            return code, fns[3][1], [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, fns[3][1], [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(rodata_payload=ro_str, code_builder=code_fn, rx_span=0x2000)
    else:
        data, info = build_pe_image(rdata_payload=ro_str, code_builder=code_fn, text_span=0x2000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r2_below_entry_cold(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Root-owned loop body & .cold fragment below entry VA, plus .cold fragment above entry VA."""
    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # Lower-VA loop body owned strictly by root_entry (no separate symbol/FDE)
        loop_lo_va = a.label("loop_lo")
        a.emit(b"\x01\xc8")              # add eax, ecx
        a.emit(b"\xff\xc1")              # inc ecx
        a.jmp_rel32("loop_hdr")

        a.pad_to(text_va + 0x40)
        # Lower-VA split cold fragment owned strictly by root_entry
        cold_lo_va = a.label("cold_lo")
        a.mov_eax_imm(0xBAD)
        cold_lo_barrier = a.emit(b"\x0f\xa2")  # cpuid
        a.emit(b"\xc3")

        # Root entry placed ABOVE both loop_lo and cold_lo
        a.pad_to(text_va + 0x200)
        root_va = a.label("root_entry")
        if sysv:
            a.emit(b"\x85\xff")          # test edi, edi
        else:
            a.emit(b"\x85\xc9")          # test ecx, ecx
        a.jcc_near("e", "cold_lo")       # branch to lower-VA cold fragment
        a.emit(b"\x31\xc0")              # xor eax, eax
        a.emit(b"\x31\xd2")              # xor edx, edx
        if sysv:
            a.emit(b"\x89\xf1")          # mov ecx, esi
        else:
            a.emit(b"\x89\xd1")          # mov ecx, edx
        a.label("loop_hdr")
        a.emit(b"\x83\xf9\x08")          # cmp ecx, 8
        a.jcc_near("l", "loop_lo")       # back-edge / loop body BELOW entry VA!
        a.emit(b"\x85\xc0")              # test eax, eax
        a.jcc_near("s", "cold_hi")       # branch to higher-VA cold fragment
        a.emit(b"\xc3")
        root_end = a.va()
        fns.append(("root_entry", root_va, root_end - root_va))

        # Higher-VA split cold fragment owned strictly by root_entry
        a.pad_to(text_va + 0x300)
        cold_hi_va = a.label("cold_hi")
        a.emit(b"\x31\xc0")              # xor eax, eax
        cold_hi_barrier = a.emit(b"\x0f\x0b")  # ud2 (trap barrier)

        code = a.finalize()
        meta = {
            "functions": {"root_entry": {"va": root_va, "va_hex": _hex(root_va), "size": root_end - root_va}},
            "root_name": "root_entry",
            "loop_lo_va": loop_lo_va,
            "loop_lo_va_hex": _hex(loop_lo_va),
            "cold_lo_va": cold_lo_va,
            "cold_lo_va_hex": _hex(cold_lo_va),
            "cold_lo_barrier_va_hex": _hex(cold_lo_barrier),
            "cold_hi_va": cold_hi_va,
            "cold_hi_va_hex": _hex(cold_hi_va),
            "cold_hi_barrier_va_hex": _hex(cold_hi_barrier),
        }
        if sysv:
            return code, root_va, [(root_va, root_end - root_va)], [("root_entry", root_va, root_end - root_va, STB_GLOBAL)], meta
        return code, root_va, [(root_va, root_end)], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r3_shared_block(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Lower-VA callee + shared tail block reachable by BOTH callee and higher-VA root."""
    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # callee_lo has 95 insns then branches into shared_tail
        c_start = a.label("callee_lo")
        a.emit(b"\x89\xf8" if sysv else b"\x89\xc8")
        for i in range(92):
            a.add_eax_imm8((i % 5) + 1)
        a.jmp_rel32("shared_tail")
        _end_fn(a, "callee_lo", c_start, fns)

        # shared_tail: reached by BOTH callee_lo (jump) and root_shared_caller (jump)
        a.pad_to(align_up(a.va() + 0x20, 0x100))
        sh_start = a.label("shared_tail")
        a.add_eax_imm8(0x11)
        sh_barrier = a.emit(b"\x0f\xa2")  # cpuid
        a.emit(b"\xc3")
        _end_fn(a, "shared_tail", sh_start, fns)

        # root_shared_caller placed ABOVE both callee_lo and shared_tail
        a.pad_to(align_up(a.va() + 0x40, 0x100))
        r_start = a.label("root_shared_caller")
        if not sysv:
            a.emit(b"\x48\x83\xec\x28")
        a.emit(b"\x85\xff" if sysv else b"\x85\xc9")  # test edi/ecx
        a.jcc_near("e", "shared_tail")  # direct jump into shared_tail!
        a.call_rel32("callee_lo")       # calls callee_lo (which also reaches shared_tail)
        a.add_eax_imm8(3)
        if not sysv:
            a.emit(b"\x48\x83\xc4\x28")
        a.emit(b"\xc3")
        _end_fn(a, "root_shared_caller", r_start, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "root_name": "root_shared_caller",
            "callee_name": "callee_lo",
            "shared_name": "shared_tail",
            "shared_va": sh_start,
            "shared_va_hex": _hex(sh_start),
            "shared_barrier_va_hex": _hex(sh_barrier),
        }
        if sysv:
            # Exclude shared_tail from symbols/FDEs so CFG traversal sees it reached from both owners
            sym_fns = [x for x in fns if x[0] != "shared_tail"]
            return code, r_start, [(v, sz) for _, v, sz in sym_fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in sym_fns], meta
        pdata_fns = [x for x in fns if x[0] != "shared_tail"]
        return code, r_start, [(v, v + sz) for _, v, sz in pdata_fns], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r4_empty_entry(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Minimal valid image whose entry VA points to an unmapped address (no decodable root)."""
    unmapped_entry = 0x40F000 if sysv else 0x1_4000_F000

    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        s = a.label("valid_helper")
        a.mov_eax_imm(42)
        a.emit(b"\xc3")
        code = a.finalize()
        meta = {
            "functions": {"valid_helper": {"va": s, "va_hex": _hex(s), "size": len(code)}},
            "missing_entry_va_hex": _hex(unmapped_entry),
        }
        if sysv:
            return code, unmapped_entry, [(s, len(code))], [("valid_helper", s, len(code), STB_GLOBAL)], meta
        return code, unmapped_entry, [(s, s + len(code))], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r5_budget_stop(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Multi-block function so --max-blocks 1 --max-insns 2 stops cleanly on budget."""
    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = a.label("budget_diamond")
        a.emit(b"\x85\xff" if sysv else b"\x85\xc9")  # test edi/ecx
        a.jcc_short("le", "bd_else")
        a.emit(b"\x89\xf0" if sysv else b"\x89\xd0")  # mov eax, esi/edx
        a.add_eax_imm8(10)
        a.emit(b"\x83\xf8\x20")  # cmp eax, 32
        a.jcc_short("g", "bd_high")
        a.add_eax_imm8(1)
        a.emit(b"\xc3")
        a.label("bd_high")
        a.add_eax_imm8(9)
        a.emit(b"\xc3")
        a.label("bd_else")
        a.emit(b"\x31\xc0")
        a.emit(b"\x31\xc9")
        a.label("bd_loop")
        a.emit(b"\x83\xf9\x04")
        a.jcc_short("ge", "bd_done")
        a.emit(b"\x01\xc8\xff\xc1")
        a.jmp_short("bd_loop")
        a.label("bd_done")
        a.emit(b"\xc3")
        _end_fn(a, "budget_diamond", s, fns)

        s = a.label("budget_ready_ctrl")
        a.emit(b"\x8d\x04\x37" if sysv else b"\x8d\x04\x11")
        a.emit(b"\xc3")
        _end_fn(a, "budget_ready_ctrl", s, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "budget_name": "budget_diamond",
            "ready_name": "budget_ready_ctrl",
        }
        if sysv:
            return code, fns[0][1], [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, fns[0][1], [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r6_imports_unresolved(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Verified import slot (PLT/GOT or IAT) coexisting with an unresolved indirect call r8."""
    def code_fn(text_va: int, plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        s = a.label("root_import_and_indirect")
        if not sysv:
            a.emit(b"\x48\x83\xec\x28")  # sub rsp, 0x28
        if sysv:
            import_call_va = a.call_rel32(plt_or_iat["ext_target"])
            target_desc = _hex(plt_or_iat["ext_target"])
        else:
            import_call_va = a.call_rip(plt_or_iat["TESTDLL.dll!ext_target"])
            target_desc = _hex(plt_or_iat["TESTDLL.dll!ext_target"])
        a.add_eax_imm8(4)
        indirect_call_va = a.emit(b"\x41\xff\xd0")  # call r8 (unresolved runtime destination)
        if not sysv:
            a.emit(b"\x48\x83\xc4\x28")  # add rsp, 0x28
        a.emit(b"\xc3")
        _end_fn(a, "root_import_and_indirect", s, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "root_name": "root_import_and_indirect",
            "import_name": "ext_target",
            "import_call_va_hex": _hex(import_call_va),
            "import_target_va_hex": target_desc,
            "indirect_call_va_hex": _hex(indirect_call_va),
        }
        if sysv:
            return code, s, [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, s, [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(plt_names=["ext_target"], code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(imports=[("TESTDLL.dll", ["ext_target"])], code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r7_abi_stop_gap(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Triggers a known ABI stop site that R4.18.11 omits even in --local mode + starved variant."""
    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 3 lower-VA callees (100 insns each) to starve the starved variant beyond row 256
        for idx in range(3):
            cname = f"gap_callee_{idx}"
            s, sz = emit_padding_alu_callee(a, cname, 100, sysv=sysv)
            fns.append((cname, s, sz))

        def emit_gap_body(label_name: str, with_callees: bool) -> int:
            s = a.label(label_name)
            a.emit(b"\x48\x83\xec\x38")          # sub rsp, 0x38
            if with_callees:
                a.call_rel32("gap_callee_0")
                a.call_rel32("gap_callee_1")
                a.call_rel32("gap_callee_2")
            # Stack-address escaping into register + movsxd + conditional branch:
            # mirrors the exact R4.18.11 TSV `no_match` opaque ABI stop class (56/61 missed in --local).
            a.emit(b"\x48\x89\x7c\x24\x10" if sysv else b"\x48\x89\x4c\x24\x10")  # mov [rsp+0x10], rdi/rcx
            stop_hint_va = a.emit(b"\x48\x8d\x44\x24\x10")  # lea rax, [rsp+0x10]
            a.emit(b"\x48\x63\x48\x00")          # movsxd rcx, dword ptr [rax]
            a.emit(b"\x48\x85\xc9")              # test rcx, rcx
            a.jcc_short("e", f"{label_name}_z")
            a.emit(b"\x89\xc8")                  # mov eax, ecx
            a.add_eax_imm8(1)
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            a.label(f"{label_name}_z")
            a.emit(b"\x31\xc0")
            a.emit(b"\x48\x83\xc4\x38")
            a.emit(b"\xc3")
            _end_fn(a, label_name, s, fns)
            return stop_hint_va

        a.pad_to(align_up(a.va() + 0x40, 0x100))
        h1 = emit_gap_body("root_abi_gap", with_callees=False)
        h2 = emit_gap_body("root_abi_gap_starved", with_callees=True)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "root_gap_name": "root_abi_gap",
            "root_starved_name": "root_abi_gap_starved",
            "gap_hint_va_hex": _hex(h1),
            "starved_hint_va_hex": _hex(h2),
        }
        if sysv:
            return code, fns[3][1], [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, fns[3][1], [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x2000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x2000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r8_ready_batch(out_dir: Path, *, sysv: bool, fname: str, mutated_imm: int = 5) -> dict[str, Any]:
    """Ready functions (arith, branch, loop, rodata_ref, summary_bridge) + Partial cpuid."""
    ro = b"r41812-rodata\x00\x00\x00" + struct.pack("<I", 0x12345678) + b"\x00" * 12

    def code_fn(text_va: int, _plt_or_iat: dict[str, int], ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # arith (mutated_imm changes bytes at same VA for cache invalidation)
        s = a.label("r8_arith")
        a.emit(b"\x8d\x04\x37" if sysv else b"\x8d\x04\x11")
        a.add_eax_imm8(mutated_imm)
        a.emit(b"\xc3")
        _end_fn(a, "r8_arith", s, fns)

        # branch
        s = a.label("r8_branch")
        a.emit(b"\x85\xff" if sysv else b"\x85\xc9")
        a.jcc_short("le", "r8_br_z")
        a.emit(b"\x8d\x46\x03" if sysv else b"\x8d\x42\x03")
        a.emit(b"\xc3")
        a.label("r8_br_z")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "r8_branch", s, fns)

        # loop
        s = a.label("r8_loop")
        a.emit(b"\x31\xc0\x31\xc9" if sysv else b"\x31\xc0\x45\x31\xc0")
        a.label("r8_lp_hdr")
        a.emit(b"\x39\xf9" if sysv else b"\x41\x39\xc8")
        a.jcc_short("ge", "r8_lp_done")
        a.emit(b"\x01\xc8\xff\xc1" if sysv else b"\x44\x01\xc0\x41\xff\xc0")
        a.jmp_short("r8_lp_hdr")
        a.label("r8_lp_done")
        a.emit(b"\xc3")
        _end_fn(a, "r8_loop", s, fns)

        # rodata_ref
        s = a.label("r8_rodata_ref")
        if sysv:
            a.lea_rdi_rip(ro_va)
            a.mov_eax_rip(ro_va + 16)
            a.emit(b"\x0f\xb6\x0f\x01\xc8\xc3")
        else:
            a.lea_rcx_rip(ro_va)
            a.mov_eax_rip(ro_va + 16)
            a.emit(b"\x0f\xb6\x11\x01\xd0\xc3")
        _end_fn(a, "r8_rodata_ref", s, fns)

        # callee_leaf_rbx (summary_bridge) + caller
        s = a.label("r8_leaf_rbx")
        a.emit(b"\x53\x89\xfb\x8d\x04\x1b\x5b\xc3" if sysv else b"\x53\x89\xcb\x8d\x04\x1b\x5b\xc3")
        _end_fn(a, "r8_leaf_rbx", s, fns)

        s = a.label("r8_summary_caller")
        a.call_rel32("r8_leaf_rbx")
        a.add_eax_imm8(9)
        a.emit(b"\xc3")
        _end_fn(a, "r8_summary_caller", s, fns)

        # partial cpuid
        s = a.label("r8_partial_cpuid")
        a.emit(b"\x89\xf8" if sysv else b"\x89\xc8")
        a.emit(b"\x0f\xa2\xc3")
        _end_fn(a, "r8_partial_cpuid", s, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "ready_names": ["r8_arith", "r8_branch", "r8_loop", "r8_rodata_ref", "r8_leaf_rbx", "r8_summary_caller"],
            "partial_names": ["r8_partial_cpuid"],
            "rodata_va_hex": _hex(ro_va),
        }
        if sysv:
            return code, fns[0][1], [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, fns[0][1], [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(rodata_payload=ro, code_builder=code_fn, rx_span=0x1000)
    else:
        data, info = build_pe_image(rdata_payload=ro, code_builder=code_fn, text_span=0x1000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


def build_r10_mcp_scope(out_dir: Path, *, sysv: bool, fname: str) -> dict[str, Any]:
    """Authorized starved root (>=3 pages at limit=100) + uncalled forbidden_root for scope checks."""
    def code_fn(text_va: int, _plt_or_iat: dict[str, int], _ro_va: int, *_rest: Any):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        for idx in range(3):
            cname = f"mcp_callee_{idx}"
            s, sz = emit_padding_alu_callee(a, cname, 100, sysv=sysv)
            fns.append((cname, s, sz))

        a.pad_to(align_up(a.va() + 0x40, 0x100))
        s = a.label("authorized_root")
        if not sysv:
            a.emit(b"\x48\x83\xec\x28")
        a.call_rel32("mcp_callee_0")
        a.add_eax_imm8(1)
        a.call_rel32("mcp_callee_1")
        a.add_eax_imm8(2)
        a.call_rel32("mcp_callee_2")
        a.add_eax_imm8(5)
        barrier_va = a.emit(b"\x0f\xa2")  # cpuid
        if not sysv:
            a.emit(b"\x48\x83\xc4\x28")
        a.emit(b"\xc3")
        _end_fn(a, "authorized_root", s, fns)

        # Separate non-called function that MUST stay OUT_OF_SCOPE for authorized_root's view
        a.pad_to(align_up(a.va() + 0x40, 0x100))
        fs = a.label("forbidden_root")
        a.mov_eax_imm(0x1337C0DE)
        a.emit(b"\xc3")
        _end_fn(a, "forbidden_root", fs, fns)

        code = a.finalize()
        meta = {
            "functions": {n: {"va": v, "va_hex": _hex(v), "size": sz} for n, v, sz in fns},
            "authorized_name": "authorized_root",
            "forbidden_name": "forbidden_root",
            "barrier_va_hex": _hex(barrier_va),
        }
        if sysv:
            return code, s, [(v, sz) for _, v, sz in fns], [(n, v, sz, STB_GLOBAL) for n, v, sz in fns], meta
        return code, s, [(v, v + sz) for _, v, sz in fns], meta

    if sysv:
        data, info = build_elf_image(code_builder=code_fn, rx_span=0x2000)
    else:
        data, info = build_pe_image(code_builder=code_fn, text_span=0x2000)
    (out_dir / fname).write_bytes(data)
    return {"file": fname, "sha256": sha256_bytes(data), "format": "ELF64" if sysv else "PE32+", **info["meta"]}


# Exact pinned real-world corpus metadata from docs/53-architecture-review.md
REAL_CORPUS_PINNED = {
    "lua": {
        "image_path": "target/r410/lua",
        "image_sha256": "890b4bdd0f2b5606b63a38cf25b518fc0786a0f8fea9b7f243c83361de195851",
        "nm_path": "target/r410/lua.nm",
        "nm_sha256": "3112eb0e67e2bf10a7fe4371e9e2586d16f99537f1574c0219e26951b45e407a",
    },
    "minigzip": {
        "image_path": "target/r410/minigzip",
        "image_sha256": "0563abb018a16142f86d976bc5d5196a0d5bb52a06b266c556594609f7053973",
        "nm_path": "target/r410/minigzip.nm",
        "nm_sha256": "3aac936d33eb930213450782ebe69b11189518644dbb32126ee4f3d058fb0ee0",
    },
}

REAL_CORPUS_8_OMISSIONS = [
    {"image": "lua", "va": "0x40e750", "name": "varinfo", "abi_site": "0x40e768", "r41811_local_abi_row": 0},
    {"image": "lua", "va": "0x411c60", "name": "luaU_dump", "abi_site": "0x411c65", "r41811_local_abi_row": 4},
    {"image": "lua", "va": "0x426450", "name": "luaH_getstr", "abi_site": "0x42647c", "r41811_local_abi_row": 0},
    {"image": "lua", "va": "0x42b540", "name": "luaV_tonumber_", "abi_site": "0x42b584", "r41811_local_abi_row": 25},
    {"image": "lua", "va": "0x42b730", "name": "luaV_tointeger", "abi_site": "0x42b7a8", "r41811_local_abi_row": 0},
    {"image": "minigzip", "va": "0x4046c0", "name": "deflateSetDictionary", "abi_site": "0x404760", "r41811_local_abi_row": 70},
    {"image": "minigzip", "va": "0x408150", "name": "gz_init", "abi_site": "0x4081dc", "r41811_local_abi_row": 49},
    {"image": "minigzip", "va": "0x40f570", "name": "_tr_flush_block", "abi_site": "0x40f5d2", "r41811_local_abi_row": 0},
]


def generate_all(out_dir: Path, write_reference: bool, reference_path: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)

    fixtures: dict[str, dict[str, Any]] = {
        "r1_elf": build_r1_root_above_callees(out_dir, sysv=True, fname="r1_root_above_callees.elf"),
        "r1_pe": build_r1_root_above_callees(out_dir, sysv=False, fname="r1_root_above_callees.exe"),
        "r2_elf": build_r2_below_entry_cold(out_dir, sysv=True, fname="r2_below_entry_cold.elf"),
        "r2_pe": build_r2_below_entry_cold(out_dir, sysv=False, fname="r2_below_entry_cold.exe"),
        "r3_elf": build_r3_shared_block(out_dir, sysv=True, fname="r3_shared_block.elf"),
        "r3_pe": build_r3_shared_block(out_dir, sysv=False, fname="r3_shared_block.exe"),
        "r4_elf": build_r4_empty_entry(out_dir, sysv=True, fname="r4_empty_entry.elf"),
        "r4_pe": build_r4_empty_entry(out_dir, sysv=False, fname="r4_empty_entry.exe"),
        "r5_elf": build_r5_budget_stop(out_dir, sysv=True, fname="r5_budget_stop.elf"),
        "r5_pe": build_r5_budget_stop(out_dir, sysv=False, fname="r5_budget_stop.exe"),
        "r6_elf": build_r6_imports_unresolved(out_dir, sysv=True, fname="r6_imports_unresolved.elf"),
        "r6_pe": build_r6_imports_unresolved(out_dir, sysv=False, fname="r6_imports_unresolved.exe"),
        "r7_elf": build_r7_abi_stop_gap(out_dir, sysv=True, fname="r7_abi_stop_gap.elf"),
        "r7_pe": build_r7_abi_stop_gap(out_dir, sysv=False, fname="r7_abi_stop_gap.exe"),
        "r8_elf": build_r8_ready_batch(out_dir, sysv=True, fname="r8_ready_batch.elf", mutated_imm=5),
        "r8_elf_mut": build_r8_ready_batch(out_dir, sysv=True, fname="r8_mutated.elf", mutated_imm=99),
        "r8_pe": build_r8_ready_batch(out_dir, sysv=False, fname="r8_ready_batch.exe", mutated_imm=5),
        "r10_elf": build_r10_mcp_scope(out_dir, sysv=True, fname="r10_mcp_scope.elf"),
        "r10_pe": build_r10_mcp_scope(out_dir, sysv=False, fname="r10_mcp_scope.exe"),
    }

    reference: dict[str, Any] = {
        "suite": "r4.18.12",
        "contract": {
            "analysis_version_min": MIN_ANALYSIS_VERSION,
            "decompile_all_schema": SCHEMA_DECOMPILE_ALL,
            "view_schema": SCHEMA_VIEW,
            "max_partial_rows": 256,
            "entry_top_n": 25,
            "valid_row_kinds": ["block_header", "modeled_step", "barrier", "edge", "notice"],
            "valid_row_scopes": ["root", "shared", "callee", "notice"],
            "groups_count": 10,
        },
        "fixtures": fixtures,
        "groups": {
            "root_above_large_callees": {"elf": "r1_elf", "pe": "r1_pe"},
            "below_entry_loop_and_cold_split": {"elf": "r2_elf", "pe": "r2_pe"},
            "shared_block_ownership": {"elf": "r3_elf", "pe": "r3_pe"},
            "missing_entry_fail_closed": {
                "elf": "r1_elf",
                "pe": "r1_pe",
                "elf_empty": "r4_elf",
                "pe_empty": "r4_pe",
                "elf_unmapped": "0xdeadbeef",
                "pe_unmapped": "0x14000dead",
            },
            "budget_stop_no_fake_va": {
                "elf": "r5_elf",
                "pe": "r5_pe",
                "max_blocks": 1,
                "max_insns": 2,
            },
            "import_slot_unresolved_runtime": {"elf": "r6_elf", "pe": "r6_pe"},
            "known_abi_stop_citation": {"elf": "r7_elf", "pe": "r7_pe"},
            "ready_batch_cache_reconciliation": {
                "elf": "r8_elf",
                "elf_mutated": "r8_elf_mut",
                "pe": "r8_pe",
                "rename_to": "r41812_renamed_fn",
            },
            "negative_tamper_and_snapshot_isolation": {
                "elf": "r1_elf",
                "pe": "r1_pe",
                "elf_other": "r8_elf",
            },
            "mcp_pagination_parents_scope": {
                "elf": "r10_elf",
                "pe": "r10_pe",
                "limit": 100,
            },
        },
        "real_corpus": {
            "pinned": REAL_CORPUS_PINNED,
            "named_omissions": REAL_CORPUS_8_OMISSIONS,
        },
    }

    if write_reference:
        reference_path.parent.mkdir(parents=True, exist_ok=True)
        reference_path.write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")

    return reference


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.12 synthetic ELF64/PE32+ blind controls.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--write-reference", action="store_true")
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()

    ref = generate_all(args.out_dir, args.write_reference, args.reference)
    print(f"Generated {len(ref['fixtures'])} fixtures in {args.out_dir}")
    if args.write_reference:
        print(f"Wrote reference to {args.reference}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
