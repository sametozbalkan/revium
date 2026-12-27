#!/usr/bin/env python3
"""Deterministic generator for R4.18.18 blind control fixtures.

Pure Python 3 stdlib — zero external packages, zero compilers required.
Builds passive, non-executed ELF64 (SysV AMD64) and PE32+ (Win64) binaries
with exact hand-assembled x86-64 machine code bytes and `.rodata`/`.rdata`/`.data`
constants into `--out` (default: `target/r41818-fixtures/`), and writes
withheld ground-truth expectations and truth vectors to `--reference`
(default: `evaluation/r41818/reference.json`).

Fixtures generated (14 binaries total, 7 ELF64 + 7 PE32+ pairs):
  1. g1_abi_mixed_args.{elf,pe}         — mixed int+FP args/returns, callee-saved regs, unused ABI slot negative
  2. g2_void_vs_return_clobber.{elf,pe} — consumed return vs void scratch rax/xmm0 + caller-saved clobber invalidation
  3. g3_tail_and_multicaller.{elf,pe}   — tail-call forwarding + two callers with distinct bindings to same callee
  4. g4_modref_byte_ranges.{elf,pe}     — mod/ref byte-range reads/writes, disjoint survival, updated read, opaque barrier
  5. g5_indirect_targets.{elf,pe}       — RO 1-target & 2-target indirect calls vs RW/reg/mixed-opaque negatives
  6. g6_loops_and_sccs.{elf,pe}         — verified & clobbering loop calls, self-recursion, 2-fn mutual recursion SCC
  7. g7_value_trace_evidence.{elf,pe}   — caller->callee->first-use propagation & evidence/provenance separation
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = Path("target/r41818-fixtures")
DEFAULT_REFERENCE = SCRIPT_DIR / "reference.json"

EXPECTED_MIN_ANALYSIS_VERSION = 25
EXPECTED_SCHEMA_VERSION = 5

ELF_BASE_VA = 0x400000
PE_IMAGE_BASE = 0x1_4000_0000
PE_TEXT_RVA = 0x1000
PE_TEXT_FILE = 0x400

# x86-64 architectural register numbers
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)
XMM0, XMM1, XMM2, XMM3 = range(4)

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

REG_NAMES = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]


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


def _rex(w: int = 0, r: int = 0, x: int = 0, b: int = 0) -> bytes:
    val = (w << 3) | (r << 2) | (x << 1) | b
    return bytes([0x40 | val]) if val else b""


def _modrm(mod: int, reg: int, rm: int) -> bytes:
    return bytes([((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)])


def _sib(scale: int, index: int, base: int) -> bytes:
    return bytes([((scale & 3) << 6) | ((index & 7) << 3) | (base & 7)])


def abi_regs(is_pe: bool) -> dict[str, int]:
    if is_pe:
        return {
            "arg1": RCX,
            "arg2": RDX,
            "arg3": R8,
            "arg4": R9,
            "fp_arg2": XMM1,  # Win64 positional slot 1 is xmm1
            "fp_arg1": XMM0,
            "fp_tmp": XMM2,
            "scratch": R10,
            "scratch2": R11,
        }
    return {
        "arg1": RDI,
        "arg2": RSI,
        "arg3": RDX,
        "arg4": RCX,
        "fp_arg2": XMM0,  # SysV FP slots are independent of int slots
        "fp_arg1": XMM0,
        "fp_tmp": XMM1,
        "scratch": R10,
        "scratch2": R11,
    }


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
    disp = slot_va - (thunk_va + 4 + 6)
    return b"\xf3\x0f\x1e\xfa" + b"\xff\x25" + struct.pack("<i", disp) + b"\x66\x0f\x1f\x44\x00\x00"


def build_eh_frame_blob(meta_va: int, fdes: list[tuple[int, int]]) -> tuple[bytes, int]:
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
    """Minimal x86-64 assembler with rel32 / RIP-relative fixups and span tracking."""

    def __init__(self, base_va: int, text_file_off: int) -> None:
        self.base_va = base_va
        self.text_file_off = text_file_off
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str | int, int]] = []

    def va(self) -> int:
        return self.base_va + len(self.buf)

    def file_off(self) -> int:
        return self.text_file_off + len(self.buf)

    def align(self, boundary: int = 16) -> None:
        pad = align_up(len(self.buf), boundary) - len(self.buf)
        if pad:
            self.buf.extend(b"\x90" * pad)

    def label(self, name: str) -> int:
        if name in self.labels:
            raise ValueError(f"duplicate label: {name}")
        self.labels[name] = self.va()
        return self.labels[name]

    def emit(self, data: bytes) -> dict[str, Any]:
        va = self.va()
        foff = self.file_off()
        self.buf.extend(data)
        return {
            "va": va,
            "va_hex": hex(va),
            "file": foff,
            "len": len(data),
            "bytes_hex": data.hex(),
        }

    def _rel32(self, op: bytes, target: str | int) -> dict[str, Any]:
        va = self.va()
        foff = self.file_off()
        self.buf.extend(op)
        patch = len(self.buf)
        self.buf.extend(b"\x00\x00\x00\x00")
        self.fixups.append((patch, target, self.va()))
        return {
            "va": va,
            "va_hex": hex(va),
            "file": foff,
            "len": len(op) + 4,
            "patch_off": patch,
        }

    def rip_insn(self, prefix_and_modrm: bytes, target: str | int) -> dict[str, Any]:
        return self._rel32(prefix_and_modrm, target)

    def call(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe8", target)

    def call_iat(self, slot_va: int) -> dict[str, Any]:
        return self._rel32(b"\xff\x15", slot_va)

    def call_rip(self, target_va: int) -> dict[str, Any]:
        return self._rel32(b"\xff\x15", target_va)

    def call_reg(self, reg: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, reg >> 3) + b"\xff" + _modrm(3, 2, reg))

    def call_mem_sib8(self, base: int, index: int) -> dict[str, Any]:
        assert (base & 7) != RBP and (index & 7) != RSP
        return self.emit(_rex(0, 0, index >> 3, base >> 3) + b"\xff" + _modrm(0, 2, 4) + _sib(3, index, base))

    def jmp(self, target: str | int) -> dict[str, Any]:
        return self._rel32(b"\xe9", target)

    def jcc(self, op2: bytes, target: str | int) -> dict[str, Any]:
        return self._rel32(op2, target)

    def je(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x84", target)

    def jne(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x85", target)

    def jge(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x8d", target)

    def jl(self, target: str | int) -> dict[str, Any]:
        return self.jcc(b"\x0f\x8c", target)

    def push(self, reg: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, reg >> 3) + bytes([0x50 | (reg & 7)]))

    def pop(self, reg: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, reg >> 3) + bytes([0x58 | (reg & 7)]))

    def sub_rsp(self, imm8: int) -> dict[str, Any]:
        return self.emit(b"\x48\x83\xec" + bytes([imm8 & 0xFF]))

    def add_rsp(self, imm8: int) -> dict[str, Any]:
        return self.emit(b"\x48\x83\xc4" + bytes([imm8 & 0xFF]))

    def prologue_call(self, is_pe: bool, saved: tuple[int, ...] = ()) -> int:
        for r in saved:
            self.push(r)
        if is_pe:
            # Entry rsp%16 == 8. Need >= 32B shadow space and rsp%16 == 0 before call.
            frame = 0x28 if (len(saved) % 2 == 0) else 0x20
        else:
            frame = 0x08 if (len(saved) % 2 == 0) else 0x00
        if frame:
            self.sub_rsp(frame)
        return frame

    def epilogue_call(self, frame: int, saved: tuple[int, ...] = ()) -> None:
        if frame:
            self.add_rsp(frame)
        for r in reversed(saved):
            self.pop(r)

    def mov64(self, dst: int, src: int) -> dict[str, Any]:
        return self.emit(_rex(1, src >> 3, 0, dst >> 3) + b"\x89" + _modrm(3, src, dst))

    def mov32(self, dst: int, src: int) -> dict[str, Any]:
        return self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x89" + _modrm(3, src, dst))

    def mov32_imm(self, dst: int, imm: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, dst >> 3) + bytes([0xB8 | (dst & 7)]) + struct.pack("<I", imm & 0xFFFF_FFFF))

    def mov32_load(self, dst: int, base: int, disp8: int = 0) -> dict[str, Any]:
        sib = b"\x24" if (base & 7) == RSP else b""
        return self.emit(_rex(0, dst >> 3, 0, base >> 3) + b"\x8b" + _modrm(1, dst, base) + sib + struct.pack("<b", disp8))

    def mov32_store(self, base: int, disp8: int, src: int) -> dict[str, Any]:
        sib = b"\x24" if (base & 7) == RSP else b""
        return self.emit(_rex(0, src >> 3, 0, base >> 3) + b"\x89" + _modrm(1, src, base) + sib + struct.pack("<b", disp8))

    def mov32_store_imm(self, base: int, disp8: int, imm: int) -> dict[str, Any]:
        sib = b"\x24" if (base & 7) == RSP else b""
        return self.emit(_rex(0, 0, 0, base >> 3) + b"\xc7" + _modrm(1, 0, base) + sib + struct.pack("<bI", disp8, imm & 0xFFFF_FFFF))

    def add32(self, dst: int, src: int) -> dict[str, Any]:
        return self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x01" + _modrm(3, src, dst))

    def add32_imm(self, dst: int, imm8: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, dst >> 3) + b"\x83" + _modrm(3, 0, dst) + struct.pack("<b", imm8))

    def sub32_imm(self, dst: int, imm8: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, dst >> 3) + b"\x83" + _modrm(3, 5, dst) + struct.pack("<b", imm8))

    def xor32(self, dst: int, src: int) -> dict[str, Any]:
        return self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x31" + _modrm(3, src, dst))

    def imul32_imm(self, dst: int, src: int, imm8: int) -> dict[str, Any]:
        return self.emit(_rex(0, dst >> 3, 0, src >> 3) + b"\x6b" + _modrm(3, dst, src) + struct.pack("<b", imm8))

    def test32(self, a: int, b: int) -> dict[str, Any]:
        return self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x85" + _modrm(3, b, a))

    def cmp32(self, a: int, b: int) -> dict[str, Any]:
        return self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x39" + _modrm(3, b, a))

    def sete_r8(self, dst: int) -> dict[str, Any]:
        return self.emit(_rex(0, 0, 0, dst >> 3) + b"\x0f\x94" + _modrm(3, 0, dst))

    def movzx_r32_r8(self, dst: int, src: int) -> dict[str, Any]:
        rex_b = _rex(0, dst >> 3, 0, src >> 3)
        if not rex_b and src >= 4:
            rex_b = b"\x40"
        return self.emit(rex_b + b"\x0f\xb6" + _modrm(3, dst, src))

    def lea_rip(self, dst: int, target_va: int) -> dict[str, Any]:
        return self.rip_insn(_rex(1, dst >> 3, 0, 0) + b"\x8d" + _modrm(0, dst, 5), target_va)

    def cvtsi2sd_r32(self, xmm_dst: int, r32_src: int) -> dict[str, Any]:
        return self.emit(b"\xf2" + _rex(0, xmm_dst >> 3, 0, r32_src >> 3) + b"\x0f\x2a" + _modrm(3, xmm_dst, r32_src))

    def cvttsd2si_r32(self, r32_dst: int, xmm_src: int) -> dict[str, Any]:
        return self.emit(b"\xf2" + _rex(0, r32_dst >> 3, 0, xmm_src >> 3) + b"\x0f\x2c" + _modrm(3, r32_dst, xmm_src))

    def addsd(self, xmm_dst: int, xmm_src: int) -> dict[str, Any]:
        return self.emit(b"\xf2" + _rex(0, xmm_dst >> 3, 0, xmm_src >> 3) + b"\x0f\x58" + _modrm(3, xmm_dst, xmm_src))

    def movsd_reg(self, xmm_dst: int, xmm_src: int) -> dict[str, Any]:
        return self.emit(b"\xf2" + _rex(0, xmm_dst >> 3, 0, xmm_src >> 3) + b"\x0f\x10" + _modrm(3, xmm_dst, xmm_src))

    def movsd_load_rip(self, xmm_dst: int, target_va: int) -> dict[str, Any]:
        return self.rip_insn(b"\xf2" + _rex(0, xmm_dst >> 3, 0, 0) + b"\x0f\x10" + _modrm(0, xmm_dst, 5), target_va)

    def movsd_store(self, base: int, disp8: int, xmm_src: int) -> dict[str, Any]:
        sib = b"\x24" if (base & 7) == RSP else b""
        return self.emit(b"\xf2" + _rex(0, xmm_src >> 3, 0, base >> 3) + b"\x0f\x11" + _modrm(1, xmm_src, base) + sib + struct.pack("<b", disp8))

    def cpuid(self) -> dict[str, Any]:
        return self.emit(b"\x0f\xa2")

    def ret(self) -> dict[str, Any]:
        return self.emit(b"\xc3")

    def finalize(self) -> bytes:
        for patch, target, next_va in self.fixups:
            tva = self.labels[target] if isinstance(target, str) else target
            disp = tva - next_va
            if not (-(1 << 31) <= disp < (1 << 31)):
                raise ValueError(f"rel32 overflow for {target}: {disp}")
            struct.pack_into("<i", self.buf, patch, disp)
        return bytes(self.buf)

    def refresh_span(self, final_bytes: bytes, span: dict[str, Any]) -> dict[str, Any]:
        rel = span["file"] - self.text_file_off
        raw = final_bytes[rel : rel + span["len"]]
        out = {k: v for k, v in span.items() if k != "patch_off"}
        out["bytes_hex"] = raw.hex()
        return out


def build_elf_image(
    *,
    plt_names: list[str] | None = None,
    rodata_payload: bytes = b"revium-r41818-ro\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    data_payload: bytes = b"",
    code_builder: Any,
    patch_ro_data: Any = None,
    needed: tuple[str, ...] = ("libc.so.6",),
) -> tuple[bytes, dict[str, Any]]:
    plt_names = plt_names or []
    ro_file, ro_va = 0x1000, ELF_BASE_VA + 0x1000
    ro_span = 0x1000
    rx_file, rx_va = ro_file + ro_span, ro_va + ro_span
    rx_span = 0x2000
    rw_file, rw_va = rx_file + rx_span, rx_va + rx_span

    plt_stride = 16
    plt_area_size = align_up(max(len(plt_names) * plt_stride, 0x10), 0x100) if plt_names else 0
    plt_sec_va = rx_va
    text_va = rx_va + plt_area_size
    text_file = rx_file + plt_area_size

    data_va = rw_va
    data_bytes = data_payload or (b"\x00" * 64)
    data_aligned = align_up(len(data_bytes), 16)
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

    code, entry_va, fdes, symbols, fns = code_builder(text_va, text_file, plt_thunks, ro_va, data_va)
    rx_size = plt_area_size + len(code)
    assert rx_size <= rx_span, f".text exceeded 8 KiB: {rx_size:#x}"

    ro_blob = bytearray(rodata_payload)
    rw_buf = bytearray(data_bytes)
    if patch_ro_data is not None:
        patch_ro_data(ro_blob, rw_buf, fns, ro_va, data_va)

    ro_len = len(ro_blob)
    sections: list[tuple[str, int, int, int, int, int, int, int, int, int]] = [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, ro_va, ro_file, ro_len, 0, 0, 16, 0),
    ]
    dyn_entries: list[tuple[int, int]] = []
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

    ro_blob.extend(b"\x00" * (align_up(len(ro_blob), 8) - len(ro_blob)))
    eh_off = len(ro_blob)
    eh_va = ro_va + eh_off
    eh_bytes, eh_hdr_len = build_eh_frame_blob(eh_va, fdes)
    ro_blob.extend(eh_bytes)
    eh_file_off = ro_file + eh_off
    cie_off = align_up(eh_hdr_len, 4)
    sections.append((".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, eh_va, eh_file_off, eh_hdr_len, 0, 0, 4, 0))
    sections.append((".eh_frame", SHT_PROGBITS, SHF_ALLOC, eh_va + cie_off, eh_file_off + cie_off, len(eh_bytes) - cie_off, 0, 0, 4, 0))
    assert len(ro_blob) <= ro_span, f"RO segment exceeded 4 KiB: {len(ro_blob):#x}"

    blobs: list[tuple[int, bytes]] = [(ro_file, bytes(ro_blob))]
    if plt_names:
        sections.append((".plt.sec", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, plt_sec_va, rx_file, len(plt_sec), 0, 0, 16, 16))
        blobs.append((rx_file, bytes(plt_sec)))

    text_sec_idx = len(sections) + 1
    sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, text_file, len(code), 0, 0, 16, 0))
    blobs.append((text_file, code))

    sections.append((".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, rw_file, len(rw_buf), 0, 0, 16, 0))
    dynamic_bytes = b""
    if plt_names:
        rw_buf.extend(b"\x00" * (data_aligned - len(rw_buf)))
        dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        needed_rw = (got_plt_va - rw_va) + got_size
        if len(rw_buf) < needed_rw:
            rw_buf.extend(b"\x00" * (needed_rw - len(rw_buf)))
        dyn_off = dynamic_va - rw_va
        rw_buf[dyn_off : dyn_off + len(dynamic_bytes)] = dynamic_bytes
        sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dynamic_va, rw_file + dyn_off, len(dynamic_bytes), dynstr_sec_idx, 0, 8, 16))
        sections.append((".got.plt", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, got_plt_va, rw_file + (got_plt_va - rw_va), got_size, 0, 0, 8, 8))
    blobs.append((rw_file, bytes(rw_buf)))

    cur_file = align_up(rw_file + len(rw_buf), 16)
    strtab, str_off = pack_strtab([s[0] for s in symbols])
    symtab = bytearray(24)
    for name, va, size in symbols:
        symtab.extend(struct.pack("<IBBHQQ", str_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, text_sec_idx, va, size))
    sym_file = cur_file
    str_file = sym_file + align_up(len(symtab), 16)
    str_idx = len(sections) + 2
    sections.append((".symtab", SHT_SYMTAB, 0, 0, sym_file, len(symtab), str_idx, 1, 8, 24))
    sections.append((".strtab", SHT_STRTAB, 0, 0, str_file, len(strtab), 0, 0, 1, 0))
    blobs.append((sym_file, bytes(symtab)))
    blobs.append((str_file, strtab))
    cur_file = align_up(str_file + len(strtab), 16)

    shstr, sh_map = pack_strtab([s[0] for s in sections] + [".shstrtab"])
    shstr_file = cur_file
    shstr_idx = len(sections) + 1
    blobs.append((shstr_file, shstr))
    sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstr_file, len(shstr), 0, 0, 1, 0))

    shoff = align_up(shstr_file + len(shstr), 8)
    shnum = len(sections) + 1
    total = shoff + shnum * 64

    phdrs: list[tuple[int, int, int, int, int, int, int]] = [
        (PT_LOAD, PF_R, ro_file, ro_va, len(ro_blob), len(ro_blob), 0x1000),
        (PT_LOAD, PF_R | PF_X, rx_file, rx_va, rx_size, rx_size, 0x1000),
        (PT_LOAD, PF_R | PF_W, rw_file, rw_va, len(rw_buf), len(rw_buf), 0x1000),
    ]
    if plt_names:
        phdrs.append((PT_DYNAMIC, PF_R | PF_W, rw_file + (dynamic_va - rw_va), dynamic_va, len(dynamic_bytes), len(dynamic_bytes), 8))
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
        "abi": "sysv_amd64",
        "format": "elf64",
        "base_va": ELF_BASE_VA,
        "entry_va": hex(entry_va),
        "rodata_va": hex(ro_va),
        "data_va": hex(data_va),
        "functions": fns,
        "plt_thunks": {k: hex(v) for k, v in plt_thunks.items()},
    }


def build_pe_image(
    *,
    imports: list[tuple[str, list[str]]] | None = None,
    rdata_payload: bytes = b"revium-r41818-pe\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    data_payload: bytes = b"",
    code_builder: Any,
    patch_ro_data: Any = None,
) -> tuple[bytes, dict[str, Any]]:
    imports = imports or []
    text_va = PE_IMAGE_BASE + PE_TEXT_RVA
    rdata_rva = PE_TEXT_RVA + 0x2000
    data_rva = rdata_rva + 0x1000
    rdata_va = PE_IMAGE_BASE + rdata_rva
    data_va = PE_IMAGE_BASE + data_rva

    rdata_aligned = align_up(len(rdata_payload), 16)
    data_bytes = data_payload or (b"\x00" * 64)
    data_aligned = align_up(len(data_bytes), 16)
    iat_base_off = data_aligned

    iat_slots: dict[str, int] = {}
    iat_layout: list[tuple[str, list[str], int]] = []
    cur_iat_off = iat_base_off
    for dll_name, funcs in imports:
        iat_rva = data_rva + cur_iat_off
        iat_layout.append((dll_name, funcs, iat_rva))
        for i, fname in enumerate(funcs):
            slot_va = PE_IMAGE_BASE + iat_rva + i * 8
            iat_slots[f"{dll_name}!{fname}"] = slot_va
            if fname not in iat_slots:
                iat_slots[fname] = slot_va
        cur_iat_off += 8 * (len(funcs) + 1)

    code, entry_va, pdata_vas, fns = code_builder(text_va, PE_TEXT_FILE, iat_slots, rdata_va, data_va)
    entry_rva = entry_va - PE_IMAGE_BASE
    text_vsize = max(len(code), 16)
    text_raw = align_up(max(len(code), 0x200), 0x200)
    assert align_up(text_vsize, 0x1000) <= (rdata_rva - PE_TEXT_RVA), ".text exceeded 2 pages"

    rdata = bytearray(rdata_payload)
    data_sec = bytearray(data_bytes)
    if patch_ro_data is not None:
        patch_ro_data(rdata, data_sec, fns, rdata_va, data_va)

    rdata.extend(b"\x00" * (rdata_aligned - len(rdata)))
    directories: dict[int, tuple[int, int]] = {}

    if pdata_vas:
        sorted_pdata = sorted(pdata_vas, key=lambda pair: pair[0])
        unwind_rva = rdata_rva + len(rdata)
        rdata.extend(b"\x01\x00\x00\x00")
        pdata_off = align_up(len(rdata), 4)
        rdata.extend(b"\x00" * (pdata_off - len(rdata)))
        pdata_rva = rdata_rva + pdata_off
        for begin_va, end_va in sorted_pdata:
            rdata.extend(struct.pack("<III", begin_va - PE_IMAGE_BASE, end_va - PE_IMAGE_BASE, unwind_rva))
        directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (pdata_rva, len(sorted_pdata) * 12)

    data_sec.extend(b"\x00" * (cur_iat_off - len(data_sec)))
    import_meta: list[dict[str, str]] = []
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
            for j, fn in enumerate(funcs):
                import_meta.append({
                    "library": dll_name,
                    "name": fn,
                    "slot": hex(PE_IMAGE_BASE + iat_rva + j * 8),
                })

        directories[IMAGE_DIRECTORY_ENTRY_IMPORT] = (imp_desc_rva, 20 * (len(iat_layout) + 1))
        directories[IMAGE_DIRECTORY_ENTRY_IAT] = (data_rva + iat_base_off, cur_iat_off - iat_base_off)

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
        "abi": "win64",
        "format": "pe32+",
        "base_va": PE_IMAGE_BASE,
        "entry_va": hex(entry_va),
        "rodata_va": hex(rdata_va),
        "data_va": hex(data_va),
        "functions": fns,
        "imports": import_meta,
    }


def _add_fn(
    a: Asm,
    name: str,
    body: Any,
    is_pe: bool,
    fdes_or_pdata: list[tuple[int, int]],
    syms: list[tuple[str, int, int]] | None = None,
) -> dict[str, Any]:
    a.align(16)
    start = a.label(name)
    foff = a.file_off()
    extra = body()
    end = a.va()
    size = end - start
    fdes_or_pdata.append((start, end if is_pe else size))
    if syms is not None:
        syms.append((name, start, size))
    info: dict[str, Any] = {
        "va": start,
        "va_hex": hex(start),
        "file_offset": foff,
        "size": size,
        "end_va": end,
        "end_va_hex": hex(end),
    }
    if isinstance(extra, dict):
        info.update(extra)
    return info


def _build_pair(
    builder_fn: Any,
    *,
    plt_names: list[str] | None = None,
    imports: list[tuple[str, list[str]]] | None = None,
    rodata: bytes | None = None,
    data: bytes | None = None,
    patch_ro_data: Any = None,
) -> tuple[tuple[bytes, dict[str, Any]], tuple[bytes, dict[str, Any]]]:
    ro = rodata if rodata is not None else (b"\x00" * 64)
    rw = data if data is not None else (b"\x00" * 64)

    def elf_cb(text_va: int, text_file: int, plt: dict[str, int], ro_va: int, rw_va: int) -> Any:
        a = Asm(text_va, text_file)
        fdes: list[tuple[int, int]] = []
        syms: list[tuple[str, int, int]] = []
        fns, entry_name = builder_fn(a, False, plt, ro_va, rw_va, fdes, syms)
        final = a.finalize()
        for finfo in fns.values():
            for sk in ("key_spans", "call_spans", "negative_spans"):
                if sk in finfo:
                    finfo[sk] = [a.refresh_span(final, sp) for sp in finfo[sk]]
        return final, fns[entry_name]["va"], fdes, syms, fns

    def pe_cb(text_va: int, text_file: int, iat: dict[str, int], rdata_va: int, data_va: int) -> Any:
        a = Asm(text_va, text_file)
        pdata: list[tuple[int, int]] = []
        fns, entry_name = builder_fn(a, True, iat, rdata_va, data_va, pdata, None)
        final = a.finalize()
        for finfo in fns.values():
            for sk in ("key_spans", "call_spans", "negative_spans"):
                if sk in finfo:
                    finfo[sk] = [a.refresh_span(final, sp) for sp in finfo[sk]]
        return final, fns[entry_name]["va"], pdata, fns

    elf = build_elf_image(
        plt_names=plt_names, rodata_payload=ro, data_payload=rw,
        code_builder=elf_cb, patch_ro_data=patch_ro_data,
    )
    pe = build_pe_image(
        imports=imports, rdata_payload=ro, data_payload=rw,
        code_builder=pe_cb, patch_ro_data=patch_ro_data,
    )
    return elf, pe


# ---------------------------------------------------------------------------
# G1: SysV & Win64 Direct Call Summaries, Mixed Int/FP Args, Callee-Saved, Unused Slot
# ---------------------------------------------------------------------------

def g1_rodata() -> bytes:
    # +0x00: 2.5 (double), +0x08: 1.25 (double), +0x10: padding
    return struct.pack("<dd", 2.5, 1.25) + (b"\x00" * 48)


def g1_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2, fp_arg2, fp_tmp = r["arg1"], r["arg2"], r["fp_arg2"], r["fp_tmp"]
    fns: dict[str, Any] = {}

    # fn_mixed_fp_callee(int32 arg1, double fp): returns (double)arg1 + fp in xmm0
    def _mixed_fp_callee() -> dict[str, Any]:
        if is_pe:
            # Win64: arg1=rcx, fp=xmm1; convert into xmm0, add xmm1 -> xmm0
            sp1 = a.cvtsi2sd_r32(XMM0, arg1)
            sp2 = a.addsd(XMM0, fp_arg2)
        else:
            # SysV: arg1=rdi, fp=xmm0; convert into xmm1, add to xmm0 -> xmm0
            sp1 = a.cvtsi2sd_r32(fp_tmp, arg1)
            sp2 = a.addsd(XMM0, fp_tmp)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "callee_mixed_fp_ret",
            "expected_int_inputs": [REG_NAMES[arg1]],
            "expected_fp_inputs": [f"xmm{fp_arg2}"],
            "expected_return_reg": "xmm0",
            "key_spans": [sp1, sp2],
        }

    # fn_mixed_fp_caller(int32 arg1): calls fn_mixed_fp_callee(arg1, 2.5) + 1.25
    def _mixed_fp_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.movsd_load_rip(fp_arg2, ro_va + 0)
        sp_call = a.call("fn_mixed_fp_callee")
        a.movsd_load_rip(fp_tmp, ro_va + 8)
        a.addsd(XMM0, fp_tmp)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "caller_mixed_fp_ret",
            "target_callee": "fn_mixed_fp_callee",
            "expected_int_inputs": [REG_NAMES[arg1]],
            "expected_fp_args": [f"xmm{fp_arg2}"],
            "expected_return_reg": "xmm0",
            "call_spans": [sp_call],
        }

    # fn_mixed_int_callee(int32 arg1, double fp): returns arg1 + (int32)fp in eax
    def _mixed_int_callee() -> dict[str, Any]:
        sp1 = a.cvttsd2si_r32(RAX, fp_arg2)
        sp2 = a.add32(RAX, arg1)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "callee_mixed_int_ret",
            "expected_int_inputs": [REG_NAMES[arg1]],
            "expected_fp_inputs": [f"xmm{fp_arg2}"],
            "expected_return_reg": "rax",
            "key_spans": [sp1, sp2],
        }

    # fn_mixed_int_caller(int32 arg1): calls fn_mixed_int_callee(arg1, 2.5) -> returns int32
    def _mixed_int_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.movsd_load_rip(fp_arg2, ro_va + 0)
        sp_call = a.call("fn_mixed_int_callee")
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "caller_mixed_int_ret",
            "target_callee": "fn_mixed_int_callee",
            "expected_int_inputs": [REG_NAMES[arg1]],
            "expected_fp_args": [f"xmm{fp_arg2}"],
            "expected_return_reg": "rax",
            "call_spans": [sp_call],
        }

    # fn_callee_saved_callee(int32 arg1): saves/restores rbx,r12 (SysV) or rbx,rsi,rdi (Win64), clobbers r10,r11
    saved_cs = (RBX, RSI, RDI) if is_pe else (RBX, R12)

    def _cs_callee() -> dict[str, Any]:
        for reg in saved_cs:
            a.push(reg)
        a.mov32(RBX, arg1)
        a.mov32_imm(R10, 0x1234)
        a.mov32_imm(R11, 0x5678)
        if is_pe:
            a.mov32(RSI, R10)
            a.mov32(RDI, R11)
        else:
            a.mov32(R12, R10)
        a.mov32(RAX, RBX)
        a.add32_imm(RAX, 11)
        for reg in reversed(saved_cs):
            a.pop(reg)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "callee_saved_leaf",
            "expected_preserved": [REG_NAMES[x] for x in saved_cs],
            "expected_clobbered": ["r10", "r11"],
            "forbidden_clobbered": [REG_NAMES[x] for x in saved_cs],
        }

    # fn_callee_saved_caller(int32 arg1, int32 arg2): keeps arg1 in rbx, arg2 in r12 (SysV) or rsi (Win64) across call
    keep2 = RSI if is_pe else R12

    def _cs_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX, keep2))
        a.mov32(RBX, arg1)
        a.mov32(keep2, arg2)
        sp_call = a.call("fn_callee_saved_callee")
        a.add32(RAX, RBX)
        a.add32(RAX, keep2)
        a.epilogue_call(fr, (RBX, keep2))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "callee_saved_caller",
            "target_callee": "fn_callee_saved_callee",
            "expected_preserved": [REG_NAMES[x] for x in saved_cs],
            "call_spans": [sp_call],
        }

    # fn_unary_callee(int32 arg1): ONLY reads arg1, ignores arg2/arg3
    def _unary_callee() -> dict[str, Any]:
        a.imul32_imm(RAX, arg1, 3)
        a.add32_imm(RAX, 1)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "unary_leaf",
            "expected_int_inputs": [REG_NAMES[arg1]],
            "forbidden_inputs": [REG_NAMES[arg2], REG_NAMES[r["arg3"]]],
        }

    # neg_unused_slot_caller(int32 arg1): writes dead arg2=0x1234 before calling unary callee
    def _neg_unused_slot() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.mov32_imm(arg2, 0x1234)  # dead ABI slot!
        sp_call = a.call("fn_unary_callee")
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "unused_abi_slot_negative",
            "target_callee": "fn_unary_callee",
            "forbidden_callee_inputs": [REG_NAMES[arg2], REG_NAMES[r["arg3"]]],
            "call_spans": [sp_call],
        }

    fns["fn_mixed_fp_callee"] = _add_fn(a, "fn_mixed_fp_callee", _mixed_fp_callee, is_pe, meta, syms)
    fns["fn_mixed_fp_caller"] = _add_fn(a, "fn_mixed_fp_caller", _mixed_fp_caller, is_pe, meta, syms)
    fns["fn_mixed_int_callee"] = _add_fn(a, "fn_mixed_int_callee", _mixed_int_callee, is_pe, meta, syms)
    fns["fn_mixed_int_caller"] = _add_fn(a, "fn_mixed_int_caller", _mixed_int_caller, is_pe, meta, syms)
    fns["fn_callee_saved_callee"] = _add_fn(a, "fn_callee_saved_callee", _cs_callee, is_pe, meta, syms)
    fns["fn_callee_saved_caller"] = _add_fn(a, "fn_callee_saved_caller", _cs_caller, is_pe, meta, syms)
    fns["fn_unary_callee"] = _add_fn(a, "fn_unary_callee", _unary_callee, is_pe, meta, syms)
    fns["neg_unused_slot_caller"] = _add_fn(a, "neg_unused_slot_caller", _neg_unused_slot, is_pe, meta, syms)
    return fns, "fn_mixed_fp_caller"


# ---------------------------------------------------------------------------
# G2: Void Callee vs. Consumed Return (Trial Semantics) & Clobbers
# ---------------------------------------------------------------------------

def g2_rodata() -> bytes:
    return struct.pack("<d", 3.5) + (b"\x00" * 56)


def g2_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2, scratch = r["arg1"], r["arg2"], r["scratch"]
    fns: dict[str, Any] = {}

    def _val_callee() -> dict[str, Any]:
        a.mov32(RAX, arg1)
        a.add32_imm(RAX, 7)
        a.ret()
        return {"kind": "positive", "expected_role": "value_callee", "expected_return_reg": "rax"}

    def _val_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call("fn_value_callee")
        a.add32_imm(RAX, 3)  # consumes rax return!
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "value_caller",
            "target_callee": "fn_value_callee",
            "expect_return_consumed": True,
            "call_spans": [sp_call],
        }

    # void callee that writes [arg1] = arg2_32 AND leaves live scratch value in eax
    def _void_scratch_callee() -> dict[str, Any]:
        a.mov32_store(arg1, 0, arg2)
        a.mov32(RAX, arg2)
        a.add32_imm(RAX, 0x55)  # dead scratch left in eax!
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "void_scratch_rax_callee",
            "scratch_reg": "rax",
        }

    def _void_scratch_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        sp_call = a.call("fn_void_scratch_callee")
        a.mov32_load(RAX, RBX, 0)  # overwrites rax WITHOUT reading callee return!
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "void_scratch_rax_caller",
            "target_callee": "fn_void_scratch_callee",
            "expect_return_consumed": False,
            "forbidden_return_consumer": "rax",
            "call_spans": [sp_call],
        }

    # void callee that writes [arg1+4] = arg2_32 AND leaves live scratch double in xmm0
    def _void_fp_scratch_callee() -> dict[str, Any]:
        a.mov32_store(arg1, 4, arg2)
        a.movsd_load_rip(XMM0, ro_va + 0)  # scratch double left in xmm0!
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "void_scratch_xmm0_callee",
            "scratch_reg": "xmm0",
        }

    def _void_fp_scratch_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        sp_call = a.call("fn_void_fp_scratch_callee")
        a.mov32_load(RAX, RBX, 4)  # ignores xmm0 completely!
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "void_scratch_xmm0_caller",
            "target_callee": "fn_void_fp_scratch_callee",
            "expect_return_consumed": False,
            "forbidden_return_consumer": "xmm0",
            "call_spans": [sp_call],
        }

    # callee that clobbers volatile scratch regs r10, r11, rdx (and rcx on SysV)
    def _clobber_callee() -> dict[str, Any]:
        a.mov32_store(arg1, 0, arg2)
        a.mov32_imm(R10, 0xDEAD)
        a.mov32_imm(R11, 0xBEEF)
        if not is_pe:
            a.mov32_imm(RCX, 0xCAFE)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "clobber_leaf",
            "expected_clobbered": ["r10", "r11"] if is_pe else ["r10", "r11", "rcx"],
        }

    # caller holds pre-call value in volatile r10 across call that clobbers r10
    def _neg_clobbered_precall() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.mov32(scratch, arg2)  # pre-call r10 = arg2
        sp_call = a.call("fn_clobber_callee")
        a.mov32(RAX, scratch)   # uses CLOBBERED r10!
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "clobbered_precall_caller",
            "target_callee": "fn_clobber_callee",
            "clobbered_reg": REG_NAMES[scratch],
            "call_spans": [sp_call],
        }

    fns["fn_value_callee"] = _add_fn(a, "fn_value_callee", _val_callee, is_pe, meta, syms)
    fns["fn_value_caller"] = _add_fn(a, "fn_value_caller", _val_caller, is_pe, meta, syms)
    fns["fn_void_scratch_callee"] = _add_fn(a, "fn_void_scratch_callee", _void_scratch_callee, is_pe, meta, syms)
    fns["fn_void_scratch_caller"] = _add_fn(a, "fn_void_scratch_caller", _void_scratch_caller, is_pe, meta, syms)
    fns["fn_void_fp_scratch_callee"] = _add_fn(a, "fn_void_fp_scratch_callee", _void_fp_scratch_callee, is_pe, meta, syms)
    fns["fn_void_fp_scratch_caller"] = _add_fn(a, "fn_void_fp_scratch_caller", _void_fp_scratch_caller, is_pe, meta, syms)
    fns["fn_clobber_callee"] = _add_fn(a, "fn_clobber_callee", _clobber_callee, is_pe, meta, syms)
    fns["neg_clobbered_precall_caller"] = _add_fn(a, "neg_clobbered_precall_caller", _neg_clobbered_precall, is_pe, meta, syms)
    return fns, "fn_value_caller"


# ---------------------------------------------------------------------------
# G3: Tail Forwarding & Multi-Caller Distinct Bindings
# ---------------------------------------------------------------------------

def g3_builder(a: Asm, is_pe: bool, _ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2 = r["arg1"], r["arg2"]
    fns: dict[str, Any] = {}

    # fn_shared_target(a, b) = a * 3 + b
    def _shared_target() -> dict[str, Any]:
        a.imul32_imm(RAX, arg1, 3)
        a.add32(RAX, arg2)
        a.ret()
        return {"kind": "positive", "expected_role": "shared_target"}

    # fn_tail_forward(a, b) = tailcall fn_shared_target(a + 1, b)
    def _tail_forward() -> dict[str, Any]:
        a.add32_imm(arg1, 1)
        sp_jmp = a.jmp("fn_shared_target")
        return {
            "kind": "positive",
            "expected_role": "tail_forward",
            "target_callee": "fn_shared_target",
            "call_spans": [sp_jmp],
        }

    # fn_caller_const() = fn_shared_target(5, 10) + 1 = 26
    def _caller_const() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.mov32_imm(arg1, 5)
        a.mov32_imm(arg2, 10)
        sp_call = a.call("fn_shared_target")
        a.add32_imm(RAX, 1)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "caller_const_binding",
            "target_callee": "fn_shared_target",
            "expected_const_result": 26,
            "call_spans": [sp_call],
        }

    # fn_caller_reg(a, b) = fn_shared_target(a, b) * 2
    def _caller_reg() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call("fn_shared_target")
        a.add32(RAX, RAX)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "caller_reg_binding",
            "target_callee": "fn_shared_target",
            "call_spans": [sp_call],
        }

    # fn_tail_caller(a, b) = fn_tail_forward(a, b)
    def _tail_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call("fn_tail_forward")
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "tail_caller",
            "target_callee": "fn_tail_forward",
            "call_spans": [sp_call],
        }

    # fn_diamond_reuse(a, b) = fn_shared_target(a, 2) + fn_shared_target(b, 5)
    def _diamond_reuse() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX, R12))
        a.mov32(R12, arg2)
        a.mov32_imm(arg2, 2)
        sp1 = a.call("fn_shared_target")
        a.mov32(RBX, RAX)
        a.mov32(arg1, R12)
        a.mov32_imm(arg2, 5)
        sp2 = a.call("fn_shared_target")
        a.add32(RAX, RBX)
        a.epilogue_call(fr, (RBX, R12))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "diamond_reuse_caller",
            "target_callee": "fn_shared_target",
            "call_spans": [sp1, sp2],
        }

    fns["fn_shared_target"] = _add_fn(a, "fn_shared_target", _shared_target, is_pe, meta, syms)
    fns["fn_tail_forward"] = _add_fn(a, "fn_tail_forward", _tail_forward, is_pe, meta, syms)
    fns["fn_caller_const"] = _add_fn(a, "fn_caller_const", _caller_const, is_pe, meta, syms)
    fns["fn_caller_reg"] = _add_fn(a, "fn_caller_reg", _caller_reg, is_pe, meta, syms)
    fns["fn_tail_caller"] = _add_fn(a, "fn_tail_caller", _tail_caller, is_pe, meta, syms)
    fns["fn_diamond_reuse"] = _add_fn(a, "fn_diamond_reuse", _diamond_reuse, is_pe, meta, syms)
    return fns, "fn_caller_const"


# ---------------------------------------------------------------------------
# G4: Mod/Ref Byte-Range Memory Effects & Opaque Callee Negative Control
# ---------------------------------------------------------------------------

def g4_builder(a: Asm, is_pe: bool, ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2 = r["arg1"], r["arg2"]
    write_off = 8 if is_pe else 4
    fns: dict[str, Any] = {}

    # fn_write_field(ptr, val): writes dword [ptr+write_off] = val
    def _write_field() -> dict[str, Any]:
        sp_w = a.mov32_store(arg1, write_off, arg2)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "modref_writer",
            "expected_write_base": REG_NAMES[arg1],
            "expected_write_offset": write_off,
            "expected_write_bits": 32,
            "key_spans": [sp_w],
        }

    # fn_disjoint_survives_caller(ptr, val): [ptr+0]=0x1111; fn_write_field(ptr, val); return [ptr+0]
    def _disjoint_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        a.mov32_store_imm(RBX, 0, 0x1111)
        sp_call = a.call("fn_write_field")
        a.mov32_load(RAX, RBX, 0)
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "disjoint_offset_survives",
            "target_callee": "fn_write_field",
            "surviving_offset": 0,
            "modified_offset": write_off,
            "call_spans": [sp_call],
        }

    # fn_updated_offset_caller(ptr, val): [ptr+write_off]=0x2222; fn_write_field(ptr, val); return [ptr+write_off]
    def _updated_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        a.mov32_store_imm(RBX, write_off, 0x2222)
        sp_call = a.call("fn_write_field")
        a.mov32_load(RAX, RBX, write_off)
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "updated_offset_after_call",
            "target_callee": "fn_write_field",
            "modified_offset": write_off,
            "call_spans": [sp_call],
        }

    # fn_rw_callee(ptr, val): eax = [ptr+0] + val; [ptr+12] = eax; return eax
    def _rw_callee() -> dict[str, Any]:
        sp_r = a.mov32_load(RAX, arg1, 0)
        a.add32(RAX, arg2)
        sp_w = a.mov32_store(arg1, 12, RAX)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "modref_reader_writer",
            "expected_write_base": REG_NAMES[arg1],
            "expected_write_offset": 12,
            "expected_write_bits": 32,
            "key_spans": [sp_r, sp_w],
        }

    def _rw_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        sp_call = a.call("fn_rw_callee")
        a.mov32_load(RAX, RBX, 12)
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "modref_rw_caller",
            "target_callee": "fn_rw_callee",
            "call_spans": [sp_call],
        }

    # neg_opaque_callee_caller(ptr): [ptr+0]=0x4444; ext_opaque(ptr); return [ptr+0]
    def _neg_opaque() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        a.mov32_store_imm(RBX, 0, 0x4444)
        if is_pe:
            sp_call = a.call_iat(ext["TESTDLL.dll!ext_opaque"])
        else:
            sp_call = a.call(ext["ext_opaque"])
        a.mov32_load(RAX, RBX, 0)
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "opaque_callee_barrier",
            "call_spans": [sp_call],
        }

    fns["fn_write_field"] = _add_fn(a, "fn_write_field", _write_field, is_pe, meta, syms)
    fns["fn_disjoint_survives_caller"] = _add_fn(a, "fn_disjoint_survives_caller", _disjoint_caller, is_pe, meta, syms)
    fns["fn_updated_offset_caller"] = _add_fn(a, "fn_updated_offset_caller", _updated_caller, is_pe, meta, syms)
    fns["fn_rw_callee"] = _add_fn(a, "fn_rw_callee", _rw_callee, is_pe, meta, syms)
    fns["fn_rw_caller"] = _add_fn(a, "fn_rw_caller", _rw_caller, is_pe, meta, syms)
    fns["neg_opaque_callee_caller"] = _add_fn(a, "neg_opaque_callee_caller", _neg_opaque, is_pe, meta, syms)
    return fns, "fn_disjoint_survives_caller"


# ---------------------------------------------------------------------------
# G5: Bounded Indirect Call Targets vs. Unresolved Alternatives
# ---------------------------------------------------------------------------

def g5_patch_tables(ro_blob: bytearray, rw_buf: bytearray, fns: dict[str, Any], _ro_va: int, _rw_va: int) -> None:
    # .rodata/.rdata layout:
    #   +0x00: single ptr -> fn_inc1
    #   +0x08: padding
    #   +0x10: 2-target RO table [fn_inc1, fn_inc2]
    #   +0x20: 2-target mixed table [fn_inc1, fn_opaque_callee]
    # .data layout:
    #   +0x00: writable ptr -> fn_inc1
    put64(ro_blob, 0x00, fns["fn_inc1"]["va"])
    put64(ro_blob, 0x10, fns["fn_inc1"]["va"])
    put64(ro_blob, 0x18, fns["fn_inc2"]["va"])
    put64(ro_blob, 0x20, fns["fn_inc1"]["va"])
    put64(ro_blob, 0x28, fns["fn_opaque_callee"]["va"])
    put64(rw_buf, 0x00, fns["fn_inc1"]["va"])


def g5_builder(a: Asm, is_pe: bool, _ext: dict[str, int], ro_va: int, rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2 = r["arg1"], r["arg2"]
    fns: dict[str, Any] = {}

    def _inc1() -> dict[str, Any]:
        a.mov32(RAX, arg1)
        a.add32_imm(RAX, 1)
        a.ret()
        return {"kind": "positive", "expected_role": "indirect_target_verified_1"}

    def _inc2() -> dict[str, Any]:
        a.mov32(RAX, arg1)
        a.add32_imm(RAX, 2)
        a.xor32(R10, R10)  # clobbers r10 (must appear in joined clobbers!)
        a.ret()
        return {"kind": "positive", "expected_role": "indirect_target_verified_2"}

    def _opaque_callee() -> dict[str, Any]:
        a.cpuid()
        a.mov32(RAX, arg1)
        a.ret()
        return {"kind": "negative", "expected_role": "indirect_target_opaque"}

    # Bounded single RO pointer indirect call
    def _ind_ro_single() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call_rip(ro_va + 0x00)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "bounded_indirect_single_ro",
            "expected_targets": ["fn_inc1"],
            "call_spans": [sp_call],
        }

    # Bounded 2-target RO table indirect call: index = (arg2 == 0) ? 1 : 0
    def _ind_ro_two() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.test32(arg2, arg2)
        a.sete_r8(R11)
        a.movzx_r32_r8(R11, R11)
        a.lea_rip(R10, ro_va + 0x10)
        sp_call = a.call_mem_sib8(R10, R11)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "bounded_indirect_two_ro",
            "expected_targets": ["fn_inc1", "fn_inc2"],
            "expected_joined_clobbers": ["r10"],
            "call_spans": [sp_call],
        }

    # Negative 1: writable global function pointer in .data
    def _neg_rw_global() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call_rip(rw_va + 0x00)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "unresolved_rw_global_indirect",
            "call_spans": [sp_call],
        }

    # Negative 2: indirect call via register parameter
    def _neg_reg_arg() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call_reg(arg2)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "unresolved_reg_indirect",
            "call_spans": [sp_call],
        }

    # Negative 3: bounded RO table containing one verified + one opaque callee
    def _neg_mixed_opaque() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.test32(arg2, arg2)
        a.sete_r8(R11)
        a.movzx_r32_r8(R11, R11)
        a.lea_rip(R10, ro_va + 0x20)
        sp_call = a.call_mem_sib8(R10, R11)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "unresolved_mixed_opaque_indirect",
            "call_spans": [sp_call],
        }

    fns["fn_inc1"] = _add_fn(a, "fn_inc1", _inc1, is_pe, meta, syms)
    fns["fn_inc2"] = _add_fn(a, "fn_inc2", _inc2, is_pe, meta, syms)
    fns["fn_opaque_callee"] = _add_fn(a, "fn_opaque_callee", _opaque_callee, is_pe, meta, syms)
    fns["fn_ind_ro_single"] = _add_fn(a, "fn_ind_ro_single", _ind_ro_single, is_pe, meta, syms)
    fns["fn_ind_ro_two"] = _add_fn(a, "fn_ind_ro_two", _ind_ro_two, is_pe, meta, syms)
    fns["neg_ind_rw_global"] = _add_fn(a, "neg_ind_rw_global", _neg_rw_global, is_pe, meta, syms)
    fns["neg_ind_reg_arg"] = _add_fn(a, "neg_ind_reg_arg", _neg_reg_arg, is_pe, meta, syms)
    fns["neg_ind_mixed_opaque"] = _add_fn(a, "neg_ind_mixed_opaque", _neg_mixed_opaque, is_pe, meta, syms)
    return fns, "fn_ind_ro_single"


# ---------------------------------------------------------------------------
# G6: Calls Inside Loops & Bounded Recursion / Mutual Recursion (SCCs)
# ---------------------------------------------------------------------------

def g6_builder(a: Asm, is_pe: bool, _ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2 = r["arg1"], r["arg2"]
    fns: dict[str, Any] = {}

    def _pure_step() -> dict[str, Any]:
        a.mov32(RAX, arg1)
        a.add32_imm(RAX, 3)
        a.ret()
        return {"kind": "positive", "expected_role": "loop_pure_callee"}

    def _write_mem_callee() -> dict[str, Any]:
        a.mov32_store(arg1, 0, arg2)
        a.ret()
        return {"kind": "positive", "expected_role": "loop_mod_callee"}

    # fn_loop_verified_call(n): sum = 0; for (i = 0; i < n; i++) sum += fn_pure_step(i); return sum
    def _loop_verified() -> dict[str, Any]:
        saved = (RBX, R12, R13)
        fr = a.prologue_call(is_pe, saved)
        a.mov32(RBX, arg1)  # n
        a.xor32(R12, R12)   # i = 0
        a.xor32(R13, R13)   # sum = 0
        a.label("g6_lv_hdr")
        a.cmp32(R12, RBX)
        a.jge("g6_lv_done")
        a.mov32(arg1, R12)
        sp_call = a.call("fn_pure_step")
        a.add32(R13, RAX)
        a.add32_imm(R12, 1)
        a.jmp("g6_lv_hdr")
        a.label("g6_lv_done")
        a.mov32(RAX, R13)
        a.epilogue_call(fr, saved)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "loop_verified_call",
            "target_callee": "fn_pure_step",
            "call_spans": [sp_call],
        }

    # neg_loop_mod_call(ptr, n): writes [ptr+0] inside loop via callee; must block hoisting [ptr+0]
    def _neg_loop_mod() -> dict[str, Any]:
        saved = (RBX, R12, R13)
        fr = a.prologue_call(is_pe, saved)
        a.mov64(RBX, arg1)  # ptr
        a.mov32(R12, arg2)  # n
        a.xor32(R13, R13)   # i = 0
        a.label("g6_lm_hdr")
        a.cmp32(R13, R12)
        a.jge("g6_lm_done")
        a.mov64(arg1, RBX)
        a.mov32(arg2, R13)
        sp_call = a.call("fn_write_mem_callee")
        a.add32_imm(R13, 1)
        a.jmp("g6_lm_hdr")
        a.label("g6_lm_done")
        a.mov32_load(RAX, RBX, 0)
        a.epilogue_call(fr, saved)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "loop_modifying_call",
            "target_callee": "fn_write_mem_callee",
            "call_spans": [sp_call],
        }

    # Self-recursive function: fn_self_rec(n) = (n == 0) ? 0 : fn_self_rec(n - 1) + 1
    def _self_rec() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.test32(arg1, arg1)
        a.je("g6_sr_base")
        a.sub32_imm(arg1, 1)
        sp_call = a.call("fn_self_rec")
        a.add32_imm(RAX, 1)
        a.epilogue_call(fr)
        a.ret()
        a.label("g6_sr_base")
        a.xor32(RAX, RAX)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "self_recursion",
            "call_spans": [sp_call],
        }

    # Mutual recursion SCC: fn_even <-> fn_odd
    def _even() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.test32(arg1, arg1)
        a.je("g6_ev_base")
        a.sub32_imm(arg1, 1)
        sp_call = a.call("fn_odd")
        a.epilogue_call(fr)
        a.ret()
        a.label("g6_ev_base")
        a.mov32_imm(RAX, 1)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "mutual_recursion_even",
            "target_callee": "fn_odd",
            "call_spans": [sp_call],
        }

    def _odd() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        a.test32(arg1, arg1)
        a.je("g6_od_base")
        a.sub32_imm(arg1, 1)
        sp_call = a.call("fn_even")
        a.epilogue_call(fr)
        a.ret()
        a.label("g6_od_base")
        a.xor32(RAX, RAX)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "mutual_recursion_odd",
            "target_callee": "fn_even",
            "call_spans": [sp_call],
        }

    fns["fn_pure_step"] = _add_fn(a, "fn_pure_step", _pure_step, is_pe, meta, syms)
    fns["fn_write_mem_callee"] = _add_fn(a, "fn_write_mem_callee", _write_mem_callee, is_pe, meta, syms)
    fns["fn_loop_verified_call"] = _add_fn(a, "fn_loop_verified_call", _loop_verified, is_pe, meta, syms)
    fns["neg_loop_mod_call"] = _add_fn(a, "neg_loop_mod_call", _neg_loop_mod, is_pe, meta, syms)
    fns["fn_self_rec"] = _add_fn(a, "fn_self_rec", _self_rec, is_pe, meta, syms)
    fns["fn_even"] = _add_fn(a, "fn_even", _even, is_pe, meta, syms)
    fns["fn_odd"] = _add_fn(a, "fn_odd", _odd, is_pe, meta, syms)
    return fns, "fn_loop_verified_call"


# ---------------------------------------------------------------------------
# G7: Caller->Callee->First-Use Value/Type Propagation & Evidence Separation
# ---------------------------------------------------------------------------

def g7_builder(a: Asm, is_pe: bool, ext: dict[str, int], _ro_va: int, _rw_va: int, meta: Any, syms: Any) -> Any:
    r = abi_regs(is_pe)
    arg1, arg2 = r["arg1"], r["arg2"]
    fns: dict[str, Any] = {}

    def _transform() -> dict[str, Any]:
        a.mov32(RAX, arg1)
        a.add32_imm(RAX, 13)
        a.ret()
        return {"kind": "positive", "expected_role": "trace_transform_callee"}

    def _write_out() -> dict[str, Any]:
        sp_w = a.mov32_store(arg1, 4, arg2)
        a.ret()
        return {"kind": "positive", "expected_role": "trace_write_callee", "key_spans": [sp_w]}

    # fn_trace_chain_caller(ptr, x): t = fn_transform(x); fn_write_out(ptr, t); return [ptr+4] + 7
    def _trace_chain_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe, (RBX,))
        a.mov64(RBX, arg1)
        a.mov32(arg1, arg2)
        sp_c1 = a.call("fn_transform")
        a.mov64(arg1, RBX)
        a.mov32(arg2, RAX)
        sp_c2 = a.call("fn_write_out")
        sp_use = a.mov32_load(RAX, RBX, 4)
        a.add32_imm(RAX, 7)
        a.epilogue_call(fr, (RBX,))
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "trace_chain_caller",
            "call_spans": [sp_c1, sp_c2],
            "key_spans": [sp_use],
        }

    # Mixed evidence: verified internal call + imported external call in same function
    def _mixed_evidence_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_c1 = a.call("fn_transform")
        a.mov32(arg1, RAX)
        if is_pe:
            sp_c2 = a.call_iat(ext["TESTDLL.dll!ext_helper"])
        else:
            sp_c2 = a.call(ext["ext_helper"])
        a.add32_imm(RAX, 1)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "positive",
            "expected_role": "mixed_verified_and_imported_evidence",
            "call_spans": [sp_c1, sp_c2],
        }

    # Negative: internal callee with opaque cpuid MUST NOT be classified verified
    def _opaque_inner() -> dict[str, Any]:
        a.cpuid()
        a.mov32(RAX, arg1)
        a.ret()
        return {"kind": "negative", "expected_role": "opaque_inner_callee"}

    def _neg_opaque_internal_caller() -> dict[str, Any]:
        fr = a.prologue_call(is_pe)
        sp_call = a.call("fn_opaque_inner")
        a.add32_imm(RAX, 5)
        a.epilogue_call(fr)
        a.ret()
        return {
            "kind": "negative",
            "expected_role": "opaque_internal_caller",
            "target_callee": "fn_opaque_inner",
            "call_spans": [sp_call],
        }

    fns["fn_transform"] = _add_fn(a, "fn_transform", _transform, is_pe, meta, syms)
    fns["fn_write_out"] = _add_fn(a, "fn_write_out", _write_out, is_pe, meta, syms)
    fns["fn_trace_chain_caller"] = _add_fn(a, "fn_trace_chain_caller", _trace_chain_caller, is_pe, meta, syms)
    fns["fn_mixed_evidence_caller"] = _add_fn(a, "fn_mixed_evidence_caller", _mixed_evidence_caller, is_pe, meta, syms)
    fns["fn_opaque_inner"] = _add_fn(a, "fn_opaque_inner", _opaque_inner, is_pe, meta, syms)
    fns["neg_opaque_internal_caller"] = _add_fn(a, "neg_opaque_internal_caller", _neg_opaque_internal_caller, is_pe, meta, syms)
    return fns, "fn_trace_chain_caller"


def generate_all(out_dir: Path, reference_path: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    specs = [
        ("g1_abi_mixed_args", g1_builder, {"rodata": g1_rodata()}),
        ("g2_void_vs_return_clobber", g2_builder, {"rodata": g2_rodata()}),
        ("g3_tail_and_multicaller", g3_builder, {}),
        (
            "g4_modref_byte_ranges",
            g4_builder,
            {"plt_names": ["ext_opaque"], "imports": [("TESTDLL.dll", ["ext_opaque"])]},
        ),
        (
            "g5_indirect_targets",
            g5_builder,
            {"rodata": b"\x00" * 64, "data": b"\x00" * 64, "patch_ro_data": g5_patch_tables},
        ),
        ("g6_loops_and_sccs", g6_builder, {}),
        (
            "g7_value_trace_evidence",
            g7_builder,
            {"plt_names": ["ext_helper"], "imports": [("TESTDLL.dll", ["ext_helper"])]},
        ),
    ]

    fixtures_meta: dict[str, Any] = {}
    for stem, builder, kwargs in specs:
        (elf_bytes, elf_meta), (pe_bytes, pe_meta) = _build_pair(builder, **kwargs)
        for ext, raw, meta in ((".elf", elf_bytes, elf_meta), (".pe", pe_bytes, pe_meta)):
            fname = f"{stem}{ext}"
            fpath = out_dir / fname
            fpath.write_bytes(raw)
            meta["file"] = fname
            meta["sha256"] = sha256_bytes(raw)
            meta["size"] = len(raw)
            fixtures_meta[fname] = meta

    reference: dict[str, Any] = {
        "schema": "revium.r41818.reference/1",
        "expected_min_analysis_version": EXPECTED_MIN_ANALYSIS_VERSION,
        "expected_schema_version": EXPECTED_SCHEMA_VERSION,
        "fixtures": fixtures_meta,
        "full_corpus": {
            "lua_path": "target/r410/lua",
            "minigzip_path": "target/r410/minigzip",
            "scope_tsv": "evaluation/reviews/r41811-function-scope.tsv",
            "baseline_ready_count": 442,
            "baseline_total_functions": 822,
            "baseline_ready_tc_lo": 0,
            "baseline_total_tc_lo": 0,
            "baseline_unverified_internal_abi_functions": 341,
            "baseline_unverified_internal_abi_occurrences": 2048,
            "baseline_lua_ready": 375,
            "baseline_minigzip_ready": 67,
            "baseline_lua_unverified_internal_abi_functions": 312,
            "baseline_minigzip_unverified_internal_abi_functions": 29,
            "baseline_lua_unverified_internal_abi_occurrences": 1942,
            "baseline_minigzip_unverified_internal_abi_occurrences": 106,
        },
        "truth_vectors": {
            "g1_mixed_fp_caller": [
                {"x": 0, "expected": 3.75},
                {"x": 4, "expected": 7.75},
                {"x": -2, "expected": 1.75},
            ],
            "g1_mixed_int_caller": [
                {"x": 0, "expected": 2},
                {"x": 10, "expected": 12},
                {"x": -5, "expected": -3},
            ],
            "g1_callee_saved_caller": [
                {"a": 3, "b": 4, "expected": 21},
                {"a": 0, "b": 0, "expected": 11},
            ],
            "g2_value_caller": [
                {"x": 0, "expected": 10},
                {"x": 5, "expected": 15},
            ],
            "g3_caller_const": 26,
            "g3_caller_reg": [
                {"a": 2, "b": 3, "expected": 18},
                {"a": 5, "b": 10, "expected": 50},
            ],
            "g3_tail_caller": [
                {"a": 2, "b": 3, "expected": 12},
                {"a": 0, "b": 7, "expected": 10},
            ],
            "g4_disjoint_survives": 0x1111,
            "g4_updated_offset": 0x9988,
            "g6_loop_verified_call": [
                {"n": 0, "expected": 0},
                {"n": 4, "expected": 18},
                {"n": 5, "expected": 25},
            ],
            "g7_trace_chain_caller": [
                {"x": 0, "expected": 20},
                {"x": 10, "expected": 30},
            ],
        },
    }

    reference_path.parent.mkdir(parents=True, exist_ok=True)
    reference_path.write_text(json.dumps(reference, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {len(fixtures_meta)} fixtures in {out_dir}")
    print(f"Wrote reference to {reference_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate R4.18.18 blind control fixtures.")
    parser.add_argument("--out", "--fixtures-dir", dest="out_dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    args = parser.parse_args()
    generate_all(args.out_dir, args.reference)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
