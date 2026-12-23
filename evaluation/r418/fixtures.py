#!/usr/bin/env python3
"""Generate 24 passive stripped x86-64 ELF64 and PE32+ fixtures for R4.18.

Covers 12 decompiler-optimization, structuring, overlay, call-summary bridge,
and real-world lifting archetypes across System V AMD64 (ELF64) and Windows x64
(PE32+). Zero symbols, zero debug sections, deterministic byte output.
Never executed.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

ELF_ENTRY = 0x2000
PE_IMAGE_BASE = 0x1_4000_0000
PE_ENTRY = PE_IMAGE_BASE + 0x1000
PE_TEXT_RAW_SIZE = 0x400

# x86-64 architectural register indices
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)


def _rex(w: int = 0, r: int = 0, x: int = 0, b: int = 0) -> bytes:
    val = (w << 3) | (r << 2) | (x << 1) | b
    return bytes([0x40 | val]) if val else b""


def _modrm(mod: int, reg: int, rm: int) -> bytes:
    return bytes([((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)])


class Asm:
    """Minimal deterministic x86-64 assembler with label fixups."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str, int, int]] = []  # (patch_pos, label, width, next_pos)

    def pos(self) -> int:
        return len(self.buf)

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"duplicate label: {name}")
        self.labels[name] = self.pos()

    def emit(self, data: bytes) -> None:
        self.buf.extend(data)

    def endbr64(self) -> None:
        self.emit(b"\xf3\x0f\x1e\xfa")

    def mov_r64_r64(self, dst: int, src: int) -> None:
        self.emit(_rex(1, src >> 3, 0, dst >> 3) + b"\x89" + _modrm(3, src, dst))

    def mov_r32_r32(self, dst: int, src: int) -> None:
        self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x89" + _modrm(3, src, dst))

    def mov_r32_imm32(self, dst: int, imm: int) -> None:
        self.emit(_rex(0, 0, 0, dst >> 3) + bytes([0xB8 | (dst & 7)]) + struct.pack("<I", imm & 0xFFFF_FFFF))

    def mov_r32_mem_disp8(self, dst: int, base: int, disp8: int) -> None:
        if not (-128 <= disp8 <= 127):
            raise ValueError(f"disp8 out of range: {disp8}")
        sib = b"\x24" if (base & 7) == RSP else b""
        self.emit(
            _rex(0, dst >> 3, 0, base >> 3)
            + b"\x8b"
            + _modrm(1, dst, base)
            + sib
            + struct.pack("<b", disp8)
        )

    def movzx_r32_r8(self, dst: int, src: int) -> None:
        # Note: safe for al/cl/dl/bl (0..3) and extended low regs with REX.
        self.emit(_rex(0, dst >> 3, 0, src >> 3) + b"\x0f\xb6" + _modrm(3, dst, src))

    def movsxd_r64_r32(self, dst: int, src: int) -> None:
        self.emit(_rex(1, dst >> 3, 0, src >> 3) + b"\x63" + _modrm(3, dst, src))

    def add_r32_r32(self, dst: int, src: int) -> None:
        self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x01" + _modrm(3, src, dst))

    def add_r32_imm8(self, dst: int, imm8: int) -> None:
        if not (-128 <= imm8 <= 127):
            raise ValueError(f"imm8 out of range: {imm8}")
        self.emit(_rex(0, 0, 0, dst >> 3) + b"\x83" + _modrm(3, 0, dst) + struct.pack("<b", imm8))

    def sub_r32_imm8(self, dst: int, imm8: int) -> None:
        if not (-128 <= imm8 <= 127):
            raise ValueError(f"imm8 out of range: {imm8}")
        self.emit(_rex(0, 0, 0, dst >> 3) + b"\x83" + _modrm(3, 5, dst) + struct.pack("<b", imm8))

    def imul_r32_r32_imm8(self, dst: int, src: int, imm8: int) -> None:
        if not (-128 <= imm8 <= 127):
            raise ValueError(f"imm8 out of range: {imm8}")
        self.emit(_rex(0, dst >> 3, 0, src >> 3) + b"\x6b" + _modrm(3, dst, src) + struct.pack("<b", imm8))

    def and_r32_imm32(self, dst: int, imm: int) -> None:
        if dst == RAX:
            self.emit(b"\x25" + struct.pack("<I", imm & 0xFFFF_FFFF))
        else:
            self.emit(_rex(0, 0, 0, dst >> 3) + b"\x81" + _modrm(3, 4, dst) + struct.pack("<I", imm & 0xFFFF_FFFF))

    def or_r32_imm32(self, dst: int, imm: int) -> None:
        if dst == RAX:
            self.emit(b"\x0d" + struct.pack("<I", imm & 0xFFFF_FFFF))
        else:
            self.emit(_rex(0, 0, 0, dst >> 3) + b"\x81" + _modrm(3, 1, dst) + struct.pack("<I", imm & 0xFFFF_FFFF))

    def xor_r32_r32(self, dst: int, src: int) -> None:
        self.emit(_rex(0, src >> 3, 0, dst >> 3) + b"\x31" + _modrm(3, src, dst))

    def not_r32(self, dst: int) -> None:
        self.emit(_rex(0, 0, 0, dst >> 3) + b"\xf7" + _modrm(3, 2, dst))

    def shl_r32_imm8(self, dst: int, imm8: int) -> None:
        self.emit(_rex(0, 0, 0, dst >> 3) + b"\xc1" + _modrm(3, 4, dst) + bytes([imm8 & 0xFF]))

    def sar_r32_1(self, dst: int) -> None:
        self.emit(_rex(0, 0, 0, dst >> 3) + b"\xd1" + _modrm(3, 7, dst))

    def div_r32(self, divisor: int) -> None:
        self.emit(_rex(0, 0, 0, divisor >> 3) + b"\xf7" + _modrm(3, 6, divisor))

    def test_r32_r32(self, a: int, b: int) -> None:
        self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x85" + _modrm(3, b, a))

    def test_r32_imm32(self, dst: int, imm: int) -> None:
        if dst == RAX:
            self.emit(b"\xa9" + struct.pack("<I", imm & 0xFFFF_FFFF))
        else:
            self.emit(_rex(0, 0, 0, dst >> 3) + b"\xf7" + _modrm(3, 0, dst) + struct.pack("<I", imm & 0xFFFF_FFFF))

    def cmp_r32_r32(self, a: int, b: int) -> None:
        self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x39" + _modrm(3, b, a))

    def cmp_mem32_disp8_imm32(self, base: int, disp8: int, imm: int) -> None:
        if not (-128 <= disp8 <= 127):
            raise ValueError(f"disp8 out of range: {disp8}")
        sib = b"\x24" if (base & 7) == RSP else b""
        self.emit(
            _rex(0, 0, 0, base >> 3)
            + b"\x81"
            + _modrm(1, 7, base)
            + sib
            + struct.pack("<bI", disp8, imm & 0xFFFF_FFFF)
        )

    def call_label(self, target: str) -> None:
        self.emit(b"\xe8")
        patch_pos = self.pos()
        self.emit(b"\x00\x00\x00\x00")
        self.fixups.append((patch_pos, target, 4, self.pos()))

    def jmp_rel8(self, target: str) -> None:
        self.emit(b"\xeb")
        patch_pos = self.pos()
        self.emit(b"\x00")
        self.fixups.append((patch_pos, target, 1, self.pos()))

    def jz_rel8(self, target: str) -> None:
        self.emit(b"\x74")
        patch_pos = self.pos()
        self.emit(b"\x00")
        self.fixups.append((patch_pos, target, 1, self.pos()))

    def je_rel8(self, target: str) -> None:
        self.jz_rel8(target)

    def jl_rel8(self, target: str) -> None:
        self.emit(b"\x7c")
        patch_pos = self.pos()
        self.emit(b"\x00")
        self.fixups.append((patch_pos, target, 1, self.pos()))

    def ret(self) -> None:
        self.emit(b"\xc3")

    def finish(self) -> bytes:
        for patch_pos, target, width, next_pos in self.fixups:
            if target not in self.labels:
                raise ValueError(f"undefined label: {target}")
            rel = self.labels[target] - next_pos
            if width == 1:
                if not (-128 <= rel <= 127):
                    raise ValueError(f"rel8 out of range for {target}: {rel}")
                struct.pack_into("<b", self.buf, patch_pos, rel)
            elif width == 4:
                if not (-(1 << 31) <= rel < (1 << 31)):
                    raise ValueError(f"rel32 out of range for {target}: {rel}")
                struct.pack_into("<i", self.buf, patch_pos, rel)
            else:
                raise ValueError(f"unsupported fixup width: {width}")
        return bytes(self.buf)


def build_elf(code: bytes) -> bytes:
    """Minimal stripped ELF64 x86-64 executable with one R|X PT_LOAD at VA 0x2000."""
    seg_off = 0x100
    buf = bytearray(seg_off + len(code))
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", buf, 16, 2, 62, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    struct.pack_into("<QQQ", buf, 24, ELF_ENTRY, 64, 0)  # e_entry, e_phoff, e_shoff=0
    struct.pack_into("<HHHH", buf, 52, 64, 56, 1, 0)  # ehsize, phentsize, phnum, shentsize
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        seg_off,
        ELF_ENTRY,
        ELF_ENTRY,
        len(code),
        len(code),
        1,  # p_align = 1
    )
    buf[seg_off:] = code
    return bytes(buf)


def build_pe(code: bytes) -> bytes:
    """Minimal stripped PE32+ x86-64 executable with one .text section (up to 0x400 bytes)."""
    assert len(code) <= PE_TEXT_RAW_SIZE, f"PE code too large: {len(code)} > {PE_TEXT_RAW_SIZE}"
    buf = bytearray(0x200 + PE_TEXT_RAW_SIZE)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", buf, 0x84, 0x8664, 1)  # Machine=AMD64, NumberOfSections=1
    struct.pack_into("<HH", buf, 0x94, 240, 0x0022)  # OptHdrSize=240, Characteristics
    struct.pack_into("<H", buf, 0x98, 0x020B)  # PE32+
    struct.pack_into("<II", buf, 0x9C, PE_TEXT_RAW_SIZE, 0)  # SizeOfCode, SizeOfInitializedData
    struct.pack_into("<II", buf, 0xA8, 0x1000, 0x1000)  # EntryPoint, BaseOfCode
    struct.pack_into("<QII", buf, 0xB0, PE_IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<H", buf, 0xC0, 6)
    struct.pack_into("<H", buf, 0xC8, 6)
    struct.pack_into("<II", buf, 0xD0, 0x2000, 0x200)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", buf, 0xDC, 3)  # Subsystem CUI
    struct.pack_into("<QQQQ", buf, 0xE0, 0x10_0000, 0x1000, 0x10_0000, 0x1000)
    struct.pack_into("<I", buf, 0x104, 16)  # NumberOfRvaAndSizes
    # Section header at 0x188
    buf[0x188:0x190] = b".text\0\0\0"
    struct.pack_into("<IIII", buf, 0x190, len(code), 0x1000, PE_TEXT_RAW_SIZE, 0x200)
    struct.pack_into("<I", buf, 0x1AC, 0x6000_0020)  # CNT_CODE | MEM_EXECUTE | MEM_READ
    buf[0x200 : 0x200 + len(code)] = code
    return bytes(buf)


def archetype_code(name: str, pe: bool) -> bytes:
    """Return exact x86-64 machine bytes for each archetype under SysV (pe=False) or Win64 (pe=True)."""
    # SysV args: #1=rdi, #2=rsi, #3=rdx, #4=rcx, #5=r8, #6=r9
    # Win64 args: #1=rcx, #2=rdx, #3=r8, #4=r9
    arg1 = RCX if pe else RDI
    arg2 = RDX if pe else RSI

    a = Asm()

    if name == "redundant_copies_and_constants":
        # Chain of redundant copies, +0, *1, and foldable constants.
        # Use r10d so Win64 (arg1=rcx) still performs a genuine copy chain.
        a.mov_r32_r32(RAX, arg1)
        a.mov_r32_r32(R10, RAX)
        a.add_r32_imm8(R10, 0)
        a.imul_r32_r32_imm8(R10, R10, 1)
        a.mov_r32_imm32(RDX, 10)
        a.add_r32_imm8(RDX, 5)
        a.add_r32_r32(R10, RDX)
        a.mov_r32_r32(RAX, R10)
        a.ret()
        return a.finish()

    if name == "zero_ext_proven_zero_high":
        # Positive Ghidra ruleaction.cc case: high bits proven zero before movzx eax, al.
        a.mov_r32_r32(RAX, arg1)
        a.and_r32_imm32(RAX, 0xFF)
        a.movzx_r32_r8(RAX, RAX)
        a.add_r32_imm8(RAX, 3)
        a.ret()
        return a.finish()

    if name == "zero_ext_nonzero_high_contrary":
        # Contrary Ghidra ruleaction.cc case: bit 8 is nonzero before movzx eax, al.
        # Mask (& 0xffu) MUST be preserved.
        a.mov_r32_r32(RAX, arg1)
        a.or_r32_imm32(RAX, 0x100)
        a.movzx_r32_r8(RAX, RAX)
        a.ret()
        return a.finish()

    if name == "bitmask_and_shift_combines":
        # Nested mask narrowing (0xff & 0x3f = 0x3f), double NOT elimination, shift combine (2 + 3 = 5).
        a.mov_r32_r32(RAX, arg1)
        a.and_r32_imm32(RAX, 0xFF)
        a.and_r32_imm32(RAX, 0x3F)
        a.not_r32(RAX)
        a.not_r32(RAX)
        a.shl_r32_imm8(RAX, 2)
        a.shl_r32_imm8(RAX, 3)
        a.ret()
        return a.finish()

    if name == "shift_overflow_contrary":
        # Contrary case: total left shift 20 + 16 = 36 >= 32 MUST fold to 0, never << 4.
        a.mov_r32_r32(RAX, arg1)
        a.shl_r32_imm8(RAX, 20)
        a.shl_r32_imm8(RAX, 16)
        a.add_r32_r32(RAX, arg2)
        a.ret()
        return a.finish()

    if name == "side_effect_trap_guard_contrary":
        # Contrary LLVM InstCombineSelect.cpp case: guarded unsigned division.
        # Copy arg2 into r10d so xor edx, edx never clobbers Win64 arg2 (rdx).
        a.mov_r32_r32(R10, arg2)
        a.test_r32_r32(R10, R10)
        a.je_rel8("zero_ret")
        a.mov_r32_r32(RAX, arg1)
        a.xor_r32_r32(RDX, RDX)
        a.div_r32(R10)
        a.ret()
        a.label("zero_ret")
        a.xor_r32_r32(RAX, RAX)
        a.ret()
        return a.finish()

    if name == "negated_branch_conditions":
        # Single-arm conditional using jl to skip body (triggers negated signed_lt in baseline).
        a.mov_r32_r32(RAX, arg1)
        a.cmp_r32_r32(arg1, arg2)
        a.jl_rel8("done")
        a.add_r32_imm8(RAX, 10)
        a.label("done")
        a.ret()
        return a.finish()

    if name == "sequential_diamonds":
        # Two sequential if/else diamonds (7 basic blocks).
        a.label("head1")
        a.test_r32_r32(arg1, arg1)
        a.je_rel8("b1")
        a.label("a1")
        a.mov_r32_r32(R10, arg1)
        a.add_r32_imm8(R10, 10)
        a.jmp_rel8("join1")
        a.label("b1")
        a.mov_r32_r32(R10, arg1)
        a.add_r32_imm8(R10, 20)
        a.label("join1")
        a.test_r32_r32(arg2, arg2)
        a.je_rel8("b2")
        a.label("a2")
        a.mov_r32_r32(R11, arg2)
        a.add_r32_imm8(R11, 3)
        a.jmp_rel8("join2")
        a.label("b2")
        a.mov_r32_r32(R11, arg2)
        a.add_r32_imm8(R11, 7)
        a.label("join2")
        a.mov_r32_r32(RAX, R10)
        a.add_r32_r32(RAX, R11)
        a.ret()
        return a.finish()

    if name == "branch_inside_loop":
        # Countdown loop containing an internal if/else diamond on parity.
        # Use mov/and/test so baseline already models every instruction and hits
        # the explicit block/goto/phi structuring fallback.
        a.xor_r32_r32(RAX, RAX)
        a.mov_r32_r32(R10, arg1)
        a.label("loop_head")
        a.test_r32_r32(R10, R10)
        a.je_rel8("done")
        a.mov_r32_r32(R11, R10)
        a.and_r32_imm32(R11, 1)
        a.test_r32_r32(R11, R11)
        a.je_rel8("is_even")
        a.add_r32_r32(RAX, R10)
        a.jmp_rel8("latch")
        a.label("is_even")
        a.add_r32_imm8(RAX, 2)
        a.label("latch")
        a.sub_r32_imm8(R10, 1)
        a.jmp_rel8("loop_head")
        a.label("done")
        a.ret()
        return a.finish()

    if name == "analyst_names_and_types_overlay":
        # Stripped pair sum reading [arg1+0] and [arg1+4] into r10d to avoid Win64 arg2 clash.
        a.mov_r32_mem_disp8(RAX, arg1, 0)
        a.mov_r32_mem_disp8(R10, arg1, 4)
        a.add_r32_r32(RAX, R10)
        a.ret()
        return a.finish()

    if name == "summarized_call_in_pseudocode":
        # Shared leaf callee called twice (previously Flow::Partial: shared call block).
        a.label("caller")
        a.call_label("helper")
        a.mov_r32_r32(R10, RAX)
        a.mov_r64_r64(arg1, arg2)
        a.call_label("helper")
        a.add_r32_r32(RAX, R10)
        a.ret()

        a.label("helper")
        a.mov_r32_r32(RAX, arg1)
        a.add_r32_imm8(RAX, 5)
        a.ret()
        return a.finish()

    if name == "real_world_ops_lifted":
        # Combines real-world Lua/minigzip blockers: endbr64 (entry + jump target),
        # cmp dword [arg1+0x18], 0x1c4f, sar eax, 1, movsxd rax, eax.
        a.endbr64()
        a.mov_r32_mem_disp8(RAX, arg1, 0x18)
        a.cmp_mem32_disp8_imm32(arg1, 0x18, 0x1C4F)
        a.je_rel8("hit")
        a.sar_r32_1(RAX)
        a.movsxd_r64_r32(RAX, RAX)
        a.ret()
        a.label("hit")
        a.endbr64()
        a.mov_r32_imm32(RAX, 1)
        a.movsxd_r64_r32(RAX, RAX)
        a.ret()
        return a.finish()

    raise ValueError(f"unknown archetype: {name}")


ARCHETYPES = [
    "redundant_copies_and_constants",
    "zero_ext_proven_zero_high",
    "zero_ext_nonzero_high_contrary",
    "bitmask_and_shift_combines",
    "shift_overflow_contrary",
    "side_effect_trap_guard_contrary",
    "negated_branch_conditions",
    "sequential_diamonds",
    "branch_inside_loop",
    "analyst_names_and_types_overlay",
    "summarized_call_in_pseudocode",
    "real_world_ops_lifted",
]


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: fixtures.py <output_dir>")
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name in ARCHETYPES:
        for pe, ext, abi in [(False, "elf", "sysv_amd64"), (True, "exe", "win64")]:
            code = archetype_code(name, pe)
            raw = build_pe(code) if pe else build_elf(code)
            fname = f"{name}.{ext}"
            (out_dir / fname).write_bytes(raw)
            manifest.append(
                {
                    "id": f"{name}_{ext}",
                    "archetype": name,
                    "file": fname,
                    "abi": abi,
                    "format": "PE32+" if pe else "ELF64",
                    "entry_va": hex(PE_ENTRY if pe else ELF_ENTRY),
                    "code_hex": code.hex(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(manifest)} stripped fixtures to {out_dir}")


if __name__ == "__main__":
    main()
