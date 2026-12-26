#!/usr/bin/env python3
"""Deterministic generator for R4.18.11 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, owned, synthetic, non-executed ELF64 SysV and PE32+ Win64
binaries into `--out-dir` (default: `target/r41811-fixtures/`), and optionally
writes frozen ground-truth metadata to `evaluation/r41811/reference.json` when
`--write-reference` is supplied.

Control groups (10):
  1. explicit_elf_parity           — ELF64 Ready (arith, branch, loop, rodata) + Partial (`c-like` + `--partial`)
  2. explicit_pe_starts_file       — PE32+ Win64 Ready + call + .rdata + Partial via `--starts-file`
  3. forward_reverse_order_parity  — ELF64 + PE32+ forward vs exact reverse order parity
  4. shared_summary_store_reuse    — 4+ callers sharing verified leaf/nested callees + opaque negative
  5. multi_mode_parity             — `--mode c-valid`, `--mode ssa`, `--mode explain` parity & fail-closed
  6. error_non_contamination       — mixed ready/unmapped/non-exec/partial/duplicate + CLI conflict flags
  7. auto_discovered_batch         — `selection == "discovered"` matching `functions --json` (ELF64 + PE32+)
  8. project_cache_lifecycle       — cold/warm/`--no-cache`, analyst rename overlay, cross-binary invalidation
  9. budgets_and_truncation        — `--max-blocks`, `--max-insns`, `--max-entries`, `--max-output-bytes`
  10. stress_batch_telemetry       — 28-function ELF64 batch parity, summary reuse & timing telemetry
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

DEFAULT_OUT_DIR = Path("target/r41811-fixtures")
DEFAULT_REFERENCE = Path("evaluation/r41811/reference.json")

SCHEMA_NAME = "revium.decompile_all/1"
MIN_ANALYSIS_VERSION = 20

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400

# ELF constants
ET_EXEC = 2
EM_X86_64 = 62
EV_CURRENT = 1
PT_LOAD = 1
PT_GNU_EH_FRAME = 0x6474E550
PF_X = 1
PF_W = 2
PF_R = 4

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHF_WRITE = 1
SHF_ALLOC = 2
SHF_EXECINSTR = 4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_FUNC = 2

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_SCN_CNT_CODE = 0x0000_0020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040
IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
IMAGE_SCN_MEM_READ = 0x4000_0000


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
            "l": b"\x7c", "ge": b"\x7d",
            "le": b"\x7e", "g": b"\x7f",
        }
        return self._rel(ops[cc], target, 1)

    def lea_rdi_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x3d", target_va, 4)

    def lea_rcx_rip(self, target_va: int) -> int:
        return self._rel(b"\x48\x8d\x0d", target_va, 4)

    def mov_eax_rip(self, target_va: int) -> int:
        return self._rel(b"\x8b\x05", target_va, 4)

    def mov_eax_imm(self, imm: int) -> int:
        return self.emit(b"\xb8" + struct.pack("<I", u32(imm)))

    def add_eax_imm32(self, imm: int) -> int:
        return self.emit(b"\x05" + struct.pack("<I", u32(imm)))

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


def build_elf_image(
    *,
    rodata_payload: bytes = b"",
    data_payload: bytes = b"",
    code_builder: Any,
    with_eh_frame: bool = True,
    with_symtab: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
    rx_span = 0x1000
    rw_file, rw_va = rx_file + rx_span, rx_va + rx_span

    text_va = rx_va
    rodata_va = ro_va
    data_va = rw_va

    code, entry_va, fdes, symbols, meta = code_builder(text_va, rodata_va, data_va)
    rx_size = len(code)
    assert rx_size <= rx_span, f".text exceeded {rx_span:#x}: {rx_size:#x}"

    ro_blob = bytearray()
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = []
    blobs: list[tuple[int, bytes]] = []

    if rodata_payload:
        ro_blob.extend(rodata_payload)
        sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_va, ro_file, len(rodata_payload), 0, 0, 16, 0))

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

    text_sec_idx = len(sections) + 1
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, rx_file, len(code), 0, 0, 16, 0))
    blobs.append((rx_file, code))

    rw_blob = bytes(data_payload)
    if rw_blob:
        sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file, len(rw_blob), 0, 0, 16, 0))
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

    return bytes(buf), {"rodata_va": rodata_va, "data_va": data_va, "entry_va": entry_va, "meta": meta}


def build_pe_image(
    *,
    rdata_payload: bytes = b"",
    code_builder: Any,
    with_pdata: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x1000
    rdata_va = PE_IMAGE_BASE + rdata_rva

    code, entry_va, pdata_vas, meta = code_builder(text_va, rdata_va)

    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 1 page"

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

    return bytes(buf), {"rdata_va": rdata_va, "entry_va": entry_va, "meta": meta}


def _end_fn(a: Asm, name: str, start: int, fns: list[tuple[str, int, int]]) -> None:
    fns.append((name, start, a.va() - start))


def _hex(va: int) -> str:
    return f"0x{va:x}"


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def build_g1_elf_explicit(out_dir: Path, *, mutated_arith_imm: int = 5) -> tuple[str, dict[str, Any]]:
    ro_str = b"revium-r41811\x00\x00\x00"  # 16 bytes
    ro_const_off = len(ro_str)
    rodata = ro_str + struct.pack("<I", 0x12345678) + b"\x00" * 12

    def builder(text_va: int, rodata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # g1_arith: return (edi + esi) + imm (mutated_arith_imm changes bytes for Group 8 cache invalidation)
        s = a.label("g1_arith")
        a.emit(b"\x8d\x04\x37")          # lea eax, [rdi + rsi]
        a.add_eax_imm8(mutated_arith_imm)
        a.emit(b"\xc3")                  # ret
        _end_fn(a, "g1_arith", s, fns)

        # g1_branch: if (edi > 0 && esi < 10) return edi + esi; return 0;
        s = a.label("g1_branch")
        a.emit(b"\x85\xff")              # test edi, edi
        a.jcc_short("le", "g1_br_zero")
        a.emit(b"\x83\xfe\x0a")          # cmp esi, 10
        a.jcc_short("ge", "g1_br_zero")
        a.emit(b"\x89\xf8")              # mov eax, edi
        a.emit(b"\x01\xf0")              # add eax, esi
        a.emit(b"\xc3")
        a.label("g1_br_zero")
        a.emit(b"\x31\xc0\xc3")          # xor eax, eax; ret
        _end_fn(a, "g1_branch", s, fns)

        # g1_loop: sum = 0; for (i = 0; i < edi; i++) sum += i; return sum;
        s = a.label("g1_loop")
        a.emit(b"\x31\xc0")              # xor eax, eax
        a.emit(b"\x31\xc9")              # xor ecx, ecx
        a.label("g1_lp_hdr")
        a.emit(b"\x39\xf9")              # cmp ecx, edi
        a.jcc_short("ge", "g1_lp_done")
        a.emit(b"\x01\xc8")              # add eax, ecx
        a.emit(b"\xff\xc1")              # inc ecx
        a.jmp_short("g1_lp_hdr")
        a.label("g1_lp_done")
        a.emit(b"\xc3")
        _end_fn(a, "g1_loop", s, fns)

        # g1_rodata_ref: touches both ro_str and ro_const so data_refs is non-empty
        s = a.label("g1_rodata_ref")
        a.lea_rdi_rip(rodata_va)
        a.mov_eax_rip(rodata_va + ro_const_off)
        a.emit(b"\x0f\xb6\x0f")          # movzx ecx, byte ptr [rdi]
        a.emit(b"\x01\xc8")              # add eax, ecx
        a.emit(b"\xc3")
        _end_fn(a, "g1_rodata_ref", s, fns)

        # g1_partial_cpuid: opaque cpuid -> Flow::Partial
        s = a.label("g1_partial_cpuid")
        a.emit(b"\x89\xf8")              # mov eax, edi
        a.emit(b"\x0f\xa2")              # cpuid
        a.emit(b"\xc3")
        _end_fn(a, "g1_partial_cpuid", s, fns)

        # g1_partial_indirect: indirect call rax -> Flow::Partial
        s = a.label("g1_partial_indirect")
        a.emit(b"\x89\xf8")              # mov eax, edi
        a.emit(b"\xff\xd0")              # call rax
        a.emit(b"\xc3")
        _end_fn(a, "g1_partial_indirect", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(name, va, sz, STB_GLOBAL) for name, va, sz in fns]
        meta = {
            "functions": {
                name: {"va": va, "va_hex": _hex(va), "size": sz}
                for name, va, sz in fns
            },
            "rodata_va": rodata_va,
            "rodata_va_hex": _hex(rodata_va),
            "expected_flows": {
                "g1_arith": "ready",
                "g1_branch": "ready",
                "g1_loop": "ready",
                "g1_rodata_ref": "ready",
                "g1_partial_cpuid": "partial",
                "g1_partial_indirect": "partial",
            },
        }
        return code, fns[0][1], fdes, syms, meta

    data, info = build_elf_image(rodata_payload=rodata, code_builder=builder)
    fname = "g1_elf_explicit.elf" if mutated_arith_imm == 5 else "g8_elf_mutated.elf"
    (out_dir / fname).write_bytes(data)
    return fname, {
        "file": fname,
        "sha256": sha256_bytes(data),
        "entry_va": info["entry_va"],
        "entry_va_hex": _hex(info["entry_va"]),
        **info["meta"],
    }


def build_g2_pe_explicit(out_dir: Path) -> tuple[str, str, dict[str, Any]]:
    rdata = b"pe-r41811\x00\x00\x00\x00\x00\x00\x00" + struct.pack("<I", 0xCAFEBABE) + b"\x00" * 12

    def builder(text_va: int, rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # pe_leaf_add: return ecx + edx
        s = a.label("pe_leaf_add")
        a.emit(b"\x8d\x04\x11")          # lea eax, [rcx + rdx]
        a.emit(b"\xc3")                  # ret
        _end_fn(a, "pe_leaf_add", s, fns)

        # pe_caller: sub rsp, 0x28; call pe_leaf_add; add eax, 7; add rsp, 0x28; ret
        s = a.label("pe_caller")
        a.emit(b"\x48\x83\xec\x28")      # sub rsp, 0x28
        a.call_rel32("pe_leaf_add")
        a.add_eax_imm8(7)
        a.emit(b"\x48\x83\xc4\x28")      # add rsp, 0x28
        a.emit(b"\xc3")
        _end_fn(a, "pe_caller", s, fns)

        # pe_branch: if (ecx > 0) return edx + 5; return edx - 1;
        s = a.label("pe_branch")
        a.emit(b"\x85\xc9")              # test ecx, ecx
        a.jcc_short("le", "pe_br_else")
        a.emit(b"\x8d\x42\x05")          # lea eax, [rdx + 5]
        a.emit(b"\xc3")
        a.label("pe_br_else")
        a.emit(b"\x8d\x42\xff")          # lea eax, [rdx - 1]
        a.emit(b"\xc3")
        _end_fn(a, "pe_branch", s, fns)

        # pe_rodata: reads .rdata string and constant
        s = a.label("pe_rodata")
        a.lea_rcx_rip(rdata_va)
        a.mov_eax_rip(rdata_va + 16)
        a.emit(b"\x0f\xb6\x11")          # movzx edx, byte ptr [rcx]
        a.emit(b"\x01\xd0")              # add eax, edx
        a.emit(b"\xc3")
        _end_fn(a, "pe_rodata", s, fns)

        # pe_partial_cpuid: opaque cpuid -> Flow::Partial
        s = a.label("pe_partial_cpuid")
        a.emit(b"\x89\xc8")              # mov eax, ecx
        a.emit(b"\x0f\xa2")              # cpuid
        a.emit(b"\xc3")
        _end_fn(a, "pe_partial_cpuid", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "functions": {
                name: {"va": va, "va_hex": _hex(va), "size": sz}
                for name, va, sz in fns
            },
            "rdata_va": rdata_va,
            "rdata_va_hex": _hex(rdata_va),
            "expected_flows": {
                "pe_leaf_add": "ready",
                "pe_caller": "ready",
                "pe_branch": "ready",
                "pe_rodata": "ready",
                "pe_partial_cpuid": "partial",
            },
        }
        return code, fns[0][1], pdata, meta

    data, info = build_pe_image(rdata_payload=rdata, code_builder=builder)
    fname = "g2_pe_explicit.exe"
    (out_dir / fname).write_bytes(data)

    fns = info["meta"]["functions"]
    starts_file = "g2_starts.txt"
    # Mix hex, decimal, comma-separated, blank lines, and # comments.
    starts_content = "\n".join([
        "# R4.18.11 PE32+ explicit starts file",
        "",
        f"{fns['pe_leaf_add']['va_hex']} # inline? keep clean line below",
        "",
        f"{fns['pe_caller']['va_hex']},{fns['pe_branch']['va']}",
        f"{fns['pe_rodata']['va_hex']}",
        f"{fns['pe_partial_cpuid']['va_hex']}",
        "",
    ]) + "\n"
    # Keep first VA line strictly a VA (no inline comment ambiguity)
    starts_content = "\n".join([
        "# R4.18.11 PE32+ explicit starts file",
        "",
        "# Win64 leaf & caller",
        f"{fns['pe_leaf_add']['va_hex']}",
        f"{fns['pe_caller']['va_hex']},{fns['pe_branch']['va']}",
        "",
        "# .rdata ref and partial",
        f"{fns['pe_rodata']['va_hex']}",
        f"{fns['pe_partial_cpuid']['va_hex']}",
        "",
    ]) + "\n"
    (out_dir / starts_file).write_text(starts_content, encoding="utf-8")

    return fname, starts_file, {
        "file": fname,
        "sha256": sha256_bytes(data),
        "starts_file": starts_file,
        "starts_order": [
            fns["pe_leaf_add"]["va_hex"],
            fns["pe_caller"]["va_hex"],
            fns["pe_branch"]["va_hex"],
            fns["pe_rodata"]["va_hex"],
            fns["pe_partial_cpuid"]["va_hex"],
        ],
        "entry_va": info["entry_va"],
        "entry_va_hex": _hex(info["entry_va"]),
        **info["meta"],
    }


def build_g4_shared_summaries_elf(out_dir: Path) -> tuple[str, dict[str, Any]]:
    def builder(text_va: int, _rodata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # callee_rbx_double: push rbx; mov ebx, edi; lea eax, [rbx + rbx]; pop rbx; ret
        # Callee-saved push/pop guarantees callers go through SummaryBridge (`summary_bridge`).
        s = a.label("callee_leaf_double")
        a.emit(b"\x53\x89\xfb\x8d\x04\x1b\x5b\xc3")
        _end_fn(a, "callee_leaf_double", s, fns)

        # callee_leaf_add10: pure arithmetic leaf (used inside branch+call callers)
        s = a.label("callee_leaf_add10")
        a.emit(b"\x8d\x47\x0a\xc3")      # lea eax, [rdi + 10]; ret
        _end_fn(a, "callee_leaf_add10", s, fns)

        # callee_nested: 2-level nested verified call (calls callee_leaf_double + callee_leaf_add10)
        s = a.label("callee_nested")
        a.call_rel32("callee_leaf_double")
        a.emit(b"\x89\xc7")              # mov edi, eax
        a.call_rel32("callee_leaf_add10")
        a.emit(b"\xc3")
        _end_fn(a, "callee_nested", s, fns)

        # callee_opaque: non-summarizable opaque callee
        s = a.label("callee_opaque")
        a.emit(b"\x0f\xa2\xc3")          # cpuid; ret
        _end_fn(a, "callee_opaque", s, fns)

        # 2 straight-line callers of callee_leaf_double -> summary_bridge
        for idx in (1, 2):
            name = f"caller_leaf_{idx}"
            s = a.label(name)
            a.call_rel32("callee_leaf_double")
            a.add_eax_imm8(idx)
            a.emit(b"\xc3")
            _end_fn(a, name, s, fns)

        # 2 branching callers of callee_nested -> summary_bridge (2-level nested!)
        for idx in (3, 4):
            name = f"caller_nested_{idx}"
            s = a.label(name)
            a.emit(b"\x85\xff")          # test edi, edi
            a.jcc_short("le", f"cn_{idx}_zero")
            a.call_rel32("callee_nested")
            a.add_eax_imm8(idx)
            a.emit(b"\xc3")
            a.label(f"cn_{idx}_zero")
            a.emit(b"\x31\xc0\xc3")
            _end_fn(a, name, s, fns)

        # caller_bad: calls opaque callee (must NOT poison valid summary store entries!)
        s = a.label("caller_bad")
        a.call_rel32("callee_opaque")
        a.emit(b"\xc3")
        _end_fn(a, "caller_bad", s, fns)

        # caller_leaf_5_after_bad: calls callee_leaf_double after caller_bad -> summary_bridge
        s = a.label("caller_leaf_5_after_bad")
        a.call_rel32("callee_leaf_double")
        a.add_eax_imm8(5)
        a.emit(b"\xc3")
        _end_fn(a, "caller_leaf_5_after_bad", s, fns)

        # caller_br_add10: branching caller of callee_leaf_add10 -> summary_bridge
        s = a.label("caller_br_add10")
        a.emit(b"\x85\xff")
        a.jcc_short("le", "cba_zero")
        a.call_rel32("callee_leaf_add10")
        a.emit(b"\xc3")
        a.label("cba_zero")
        a.emit(b"\x31\xc0\xc3")
        _end_fn(a, "caller_br_add10", s, fns)

        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(name, va, sz, STB_GLOBAL) for name, va, sz in fns]
        meta = {
            "functions": {
                name: {"va": va, "va_hex": _hex(va), "size": sz}
                for name, va, sz in fns
            },
            "callers_order": [
                "caller_leaf_1",
                "caller_leaf_2",
                "caller_nested_3",
                "caller_bad",
                "caller_nested_4",
                "caller_leaf_5_after_bad",
                "caller_br_add10",
                "callee_nested",
                "callee_leaf_double",
                "callee_leaf_add10",
            ],
        }
        return code, fns[0][1], fdes, syms, meta

    data, info = build_elf_image(code_builder=builder)
    fname = "g4_shared_summaries.elf"
    (out_dir / fname).write_bytes(data)
    return fname, {
        "file": fname,
        "sha256": sha256_bytes(data),
        "entry_va": info["entry_va"],
        "entry_va_hex": _hex(info["entry_va"]),
        **info["meta"],
    }


def build_g4_shared_summaries_pe(out_dir: Path) -> tuple[str, dict[str, Any]]:
    def builder(text_va: int, _rdata_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # pe_sum_leaf: push rbx; mov ebx, ecx; lea eax, [rbx + rbx + 3]; pop rbx; ret
        s = a.label("pe_sum_leaf")
        a.emit(b"\x53\x89\xcb\x8d\x44\x1b\x03\x5b\xc3")
        _end_fn(a, "pe_sum_leaf", s, fns)

        s = a.label("pe_sum_opaque")
        a.emit(b"\x0f\xa2\xc3")          # cpuid; ret
        _end_fn(a, "pe_sum_opaque", s, fns)

        for idx in (1, 2, 3, 4):
            name = f"pe_sum_caller_{idx}"
            s = a.label(name)
            a.call_rel32("pe_sum_leaf")
            a.add_eax_imm8(idx)
            a.emit(b"\xc3")
            _end_fn(a, name, s, fns)

        s = a.label("pe_sum_caller_bad")
        a.call_rel32("pe_sum_opaque")
        a.emit(b"\xc3")
        _end_fn(a, "pe_sum_caller_bad", s, fns)

        code = a.finalize()
        pdata = [(va, va + sz) for _, va, sz in fns]
        meta = {
            "functions": {
                name: {"va": va, "va_hex": _hex(va), "size": sz}
                for name, va, sz in fns
            },
            "callers_order": [
                "pe_sum_caller_1",
                "pe_sum_caller_2",
                "pe_sum_caller_bad",
                "pe_sum_caller_3",
                "pe_sum_caller_4",
                "pe_sum_leaf",
            ],
        }
        return code, fns[0][1], pdata, meta

    data, info = build_pe_image(code_builder=builder)
    fname = "g4_shared_summaries.exe"
    (out_dir / fname).write_bytes(data)
    return fname, {
        "file": fname,
        "sha256": sha256_bytes(data),
        "entry_va": info["entry_va"],
        "entry_va_hex": _hex(info["entry_va"]),
        **info["meta"],
    }


def build_g10_stress_24(out_dir: Path) -> tuple[str, dict[str, Any]]:
    """Build a 28-function ELF64 fixture: 3 shared leaves (summary_bridge), 18 callers, 4 standalone Ready, 3 Partial."""
    def builder(text_va: int, _rodata_va: int, _data_va: int):
        a = Asm(text_va)
        fns: list[tuple[str, int, int]] = []

        # 3 shared verified leaf callees with callee-saved push/pop so callers hit SummaryBridge
        s = a.label("leaf_add")
        a.emit(b"\x53\x89\xfb\x8d\x43\x07\x5b\xc3")      # push rbx; mov ebx, edi; lea eax, [rbx+7]; pop rbx; ret
        _end_fn(a, "leaf_add", s, fns)

        s = a.label("leaf_mul3")
        a.emit(b"\x53\x89\xfb\x8d\x04\x5b\x5b\xc3")      # push rbx; mov ebx, edi; lea eax, [rbx+rbx*2]; pop rbx; ret
        _end_fn(a, "leaf_mul3", s, fns)

        s = a.label("leaf_xor")
        a.emit(b"\x53\x89\xfb\x89\xd8\x35\x5a\x00\x00\x00\x5b\xc3")  # push rbx; ... xor eax, 0x5a; pop rbx; ret
        _end_fn(a, "leaf_xor", s, fns)

        # 18 callers (6 per leaf) hitting SummaryBridge
        for leaf_name in ("leaf_add", "leaf_mul3", "leaf_xor"):
            for i in range(6):
                name = f"call_{leaf_name}_{i}"
                s = a.label(name)
                a.call_rel32(leaf_name)
                a.add_eax_imm8(i + 1)
                a.emit(b"\xc3")
                _end_fn(a, name, s, fns)

        # 4 standalone Ready functions (arithmetic, branch, loop, shift-mask)
        s = a.label("solo_arith")
        a.emit(b"\x8d\x04\x37")          # lea eax, [rdi + rsi]
        a.emit(b"\x01\xf8")              # add eax, edi
        a.add_eax_imm8(13)
        a.emit(b"\xc3")
        _end_fn(a, "solo_arith", s, fns)

        s = a.label("solo_branch")
        a.emit(b"\x85\xff")              # test edi, edi
        a.jcc_short("g", "sb_pos")
        a.mov_eax_imm(100)
        a.emit(b"\xc3")
        a.label("sb_pos")
        a.emit(b"\x8d\x47\x14")          # lea eax, [rdi + 20]
        a.emit(b"\xc3")
        _end_fn(a, "solo_branch", s, fns)

        s = a.label("solo_loop")
        a.emit(b"\x31\xc0\x31\xc9")      # xor eax, eax; xor ecx, ecx
        a.label("sl_hdr")
        a.emit(b"\x39\xf9")              # cmp ecx, edi
        a.jcc_short("ge", "sl_done")
        a.emit(b"\x01\xc8\xff\xc1")      # add eax, ecx; inc ecx
        a.jmp_short("sl_hdr")
        a.label("sl_done")
        a.emit(b"\xc3")
        _end_fn(a, "solo_loop", s, fns)

        s = a.label("solo_mask")
        a.emit(b"\x89\xf8")              # mov eax, edi
        a.emit(b"\xc1\xe0\x02")          # shl eax, 2
        a.emit(b"\x25\xff\x00\x00\x00")  # and eax, 0xff
        a.emit(b"\xc3")
        _end_fn(a, "solo_mask", s, fns)

        # 3 Partial functions
        s = a.label("partial_cpuid")
        a.emit(b"\x89\xf8\x0f\xa2\xc3")
        _end_fn(a, "partial_cpuid", s, fns)

        s = a.label("partial_indcall")
        a.emit(b"\x89\xf8\xff\xd0\xc3")
        _end_fn(a, "partial_indcall", s, fns)

        s = a.label("partial_rdtsc")
        a.emit(b"\x0f\x31\xc3")          # rdtsc; ret
        _end_fn(a, "partial_rdtsc", s, fns)

        assert len(fns) == 28, f"expected 28 functions, got {len(fns)}"
        code = a.finalize()
        fdes = [(va, sz) for _, va, sz in fns]
        syms = [(name, va, sz, STB_GLOBAL) for name, va, sz in fns]
        meta = {
            "functions": {
                name: {"va": va, "va_hex": _hex(va), "size": sz}
                for name, va, sz in fns
            },
            "all_order": [name for name, _, _ in fns],
            "count": len(fns),
        }
        return code, fns[0][1], fdes, syms, meta

    data, info = build_elf_image(code_builder=builder)
    fname = "g10_stress_28.elf"
    (out_dir / fname).write_bytes(data)
    return fname, {
        "file": fname,
        "sha256": sha256_bytes(data),
        "entry_va": info["entry_va"],
        "entry_va_hex": _hex(info["entry_va"]),
        **info["meta"],
    }


def generate_all(out_dir: Path, write_reference: bool, reference_path: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)

    _, g1 = build_g1_elf_explicit(out_dir, mutated_arith_imm=5)
    _, g8_mut = build_g1_elf_explicit(out_dir, mutated_arith_imm=99)
    _, _, g2 = build_g2_pe_explicit(out_dir)
    _, g4_elf = build_g4_shared_summaries_elf(out_dir)
    _, g4_pe = build_g4_shared_summaries_pe(out_dir)
    _, g10 = build_g10_stress_24(out_dir)

    g1_fns = g1["functions"]
    g2_fns = g2["functions"]

    reference: dict[str, Any] = {
        "suite": "r4.18.11",
        "contract": {
            "schema": SCHEMA_NAME,
            "min_analysis_version": MIN_ANALYSIS_VERSION,
            "groups_count": 10,
            "valid_modes": ["c-like", "c-valid", "ssa", "explain"],
        },
        "fixtures": {
            "g1_elf": g1,
            "g8_elf_mutated": g8_mut,
            "g2_pe": g2,
            "g4_elf": g4_elf,
            "g4_pe": g4_pe,
            "g10_stress": g10,
        },
        "groups": {
            "explicit_elf_parity": {
                "fixture": "g1_elf",
                "starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_loop"]["va_hex"],
                    g1_fns["g1_rodata_ref"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                    g1_fns["g1_partial_indirect"]["va_hex"],
                ],
            },
            "explicit_pe_starts_file": {
                "fixture": "g2_pe",
                "starts_file": g2["starts_file"],
                "starts": g2["starts_order"],
            },
            "forward_reverse_order_parity": {
                "elf_fixture": "g1_elf",
                "elf_starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_rodata_ref"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                    "0xdeadbeef",
                    g1_fns["g1_loop"]["va_hex"],
                ],
                "pe_fixture": "g2_pe",
                "pe_starts": [
                    g2_fns["pe_caller"]["va_hex"],
                    g2_fns["pe_leaf_add"]["va_hex"],
                    g2_fns["pe_partial_cpuid"]["va_hex"],
                    "0x14000dead",
                    g2_fns["pe_rodata"]["va_hex"],
                ],
            },
            "shared_summary_store_reuse": {
                "elf_fixture": "g4_elf",
                "elf_starts": [g4_elf["functions"][n]["va_hex"] for n in g4_elf["callers_order"]],
                "pe_fixture": "g4_pe",
                "pe_starts": [g4_pe["functions"][n]["va_hex"] for n in g4_pe["callers_order"]],
            },
            "multi_mode_parity": {
                "fixture": "g1_elf",
                "starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_loop"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                ],
            },
            "error_non_contamination": {
                "fixture": "g1_elf",
                "starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    "0xdeadbeef",
                    g1["rodata_va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_loop"]["va_hex"],
                ],
                "unmapped_va": "0xdeadbeef",
                "non_exec_va": g1["rodata_va_hex"],
            },
            "auto_discovered_batch": {
                "elf_fixture": "g1_elf",
                "pe_fixture": "g2_pe",
            },
            "project_cache_lifecycle": {
                "fixture": "g1_elf",
                "mutated_fixture": "g8_elf_mutated",
                "starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_loop"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                ],
                "rename_va": g1_fns["g1_arith"]["va_hex"],
                "rename_to": "batch_renamed_fn",
            },
            "budgets_and_truncation": {
                "fixture": "g1_elf",
                "budget_va": g1_fns["g1_branch"]["va_hex"],
                "starts": [
                    g1_fns["g1_arith"]["va_hex"],
                    g1_fns["g1_branch"]["va_hex"],
                    g1_fns["g1_loop"]["va_hex"],
                    g1_fns["g1_rodata_ref"]["va_hex"],
                    g1_fns["g1_partial_cpuid"]["va_hex"],
                ],
                "max_blocks": 1,
                "max_insns": 2,
                "max_entries": 2,
                "max_output_bytes": 128,
            },
            "stress_batch_telemetry": {
                "fixture": "g10_stress",
                "starts": [g10["functions"][n]["va_hex"] for n in g10["all_order"]],
                "min_functions": 24,
            },
        },
    }

    if write_reference:
        reference_path.parent.mkdir(parents=True, exist_ok=True)
        reference_path.write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")

    return reference


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.11 synthetic ELF64/PE32+ batch controls.")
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
