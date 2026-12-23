#!/usr/bin/env python3
"""Generate 24 passive stripped x86-64 ELF64 and PE32+ fixtures for R4.17.

Covers 12 interprocedural & Path B LLIL/OpaqueEffect archetypes across both
System V AMD64 (ELF64) and Windows x64 (PE32+).
Zero symbols, zero debug sections, deterministic byte output.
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

    def mov_mem_disp8_r32(self, base: int, disp8: int, src: int) -> None:
        if not (-128 <= disp8 <= 127):
            raise ValueError(f"disp8 out of range: {disp8}")
        sib = b"\x24" if (base & 7) == RSP else b""
        self.emit(
            _rex(0, src >> 3, 0, base >> 3)
            + b"\x89"
            + _modrm(1, src, base)
            + sib
            + struct.pack("<b", disp8)
        )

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

    def test_r32_r32(self, a: int, b: int) -> None:
        self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x85" + _modrm(3, b, a))

    def cmp_r32_r32(self, a: int, b: int) -> None:
        self.emit(_rex(0, b >> 3, 0, a >> 3) + b"\x39" + _modrm(3, b, a))

    def push_r64(self, reg: int) -> None:
        self.emit(_rex(0, 0, 0, reg >> 3) + bytes([0x50 | (reg & 7)]))

    def pop_r64(self, reg: int) -> None:
        self.emit(_rex(0, 0, 0, reg >> 3) + bytes([0x58 | (reg & 7)]))

    def call_reg(self, reg: int) -> None:
        self.emit(_rex(0, 0, 0, reg >> 3) + b"\xff" + _modrm(3, 2, reg))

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

    def cpuid(self) -> None:
        self.emit(b"\x0f\xa2")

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

    if name == "shared_callee_diamond":
        # Caller calls the SAME leaf callee `helper` twice with different values.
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

    if name == "nested_call_chain":
        # caller -> mid -> leaf
        a.label("caller")
        a.call_label("mid")
        a.ret()

        a.label("mid")
        a.call_label("leaf")
        a.add_r32_imm8(RAX, 3)
        a.ret()

        a.label("leaf")
        a.mov_r32_r32(RAX, arg1)
        a.add_r32_imm8(RAX, 7)
        a.ret()
        return a.finish()

    if name == "five_sequential_calls":
        # Exceeds legacy MAX_CALLS = 4 with 5 distinct arithmetic leaves.
        a.label("caller")
        a.call_label("f1")
        a.mov_r32_r32(R10, RAX)
        a.call_label("f2")
        a.add_r32_r32(R10, RAX)
        a.call_label("f3")
        a.add_r32_r32(R10, RAX)
        a.call_label("f4")
        a.add_r32_r32(R10, RAX)
        a.call_label("f5")
        a.add_r32_r32(RAX, R10)
        a.ret()

        for k in range(1, 6):
            a.label(f"f{k}")
            a.mov_r32_r32(RAX, arg1)
            a.add_r32_imm8(RAX, k)
            a.ret()
        return a.finish()

    if name == "arg_pointer_write":
        # writer(arg1, arg2): mov [arg1+8], arg2_32; mov eax, [arg1+8]; ret
        a.label("caller")
        a.call_label("writer")
        a.ret()

        a.label("writer")
        a.mov_mem_disp8_r32(arg1, 8, arg2)
        a.mov_r32_mem_disp8(RAX, arg1, 8)
        a.ret()
        return a.finish()

    if name == "competing_alias_write":
        # Caller preserves arg1 in r11, reads [r11+8], calls writer(arg2, 99)
        # where arg2 may alias caller's arg1, then reloads [r11+8].
        a.label("caller")
        a.mov_r64_r64(R11, arg1)
        a.mov_r32_mem_disp8(R10, R11, 8)
        a.mov_r64_r64(arg1, arg2)
        a.mov_r32_imm32(arg2, 99)
        a.call_label("writer")
        a.mov_r32_mem_disp8(RAX, R11, 8)
        a.add_r32_r32(RAX, R10)
        a.ret()

        a.label("writer")
        a.mov_mem_disp8_r32(arg1, 8, arg2)
        a.ret()
        return a.finish()

    if name == "callee_saved_preservation":
        # Caller holds arg1 in rbx across helper, which saves/restores rbx and clobbers r10d.
        a.label("caller")
        a.mov_r64_r64(RBX, arg1)
        a.call_label("helper")
        a.mov_r32_mem_disp8(RDX, RBX, 4)
        a.add_r32_r32(RAX, RDX)
        a.ret()

        a.label("helper")
        a.push_r64(RBX)
        a.mov_r64_r64(RBX, arg1)
        a.mov_r32_mem_disp8(RAX, RBX, 0)
        a.mov_r32_imm32(R10, 1)
        a.add_r32_r32(RAX, R10)
        a.pop_r64(RBX)
        a.ret()
        return a.finish()

    if name == "self_recursion":
        a.label("caller")
        a.call_label("rec")
        a.ret()

        a.label("rec")
        a.test_r32_r32(arg1, arg1)
        a.jz_rel8("rec_done")
        a.sub_r32_imm8(arg1, 1)
        a.call_label("rec")
        a.label("rec_done")
        a.ret()
        return a.finish()

    if name == "mutual_recursion":
        a.label("caller")
        a.call_label("fn_a")
        a.ret()

        a.label("fn_a")
        a.test_r32_r32(arg1, arg1)
        a.jz_rel8("a_done")
        a.sub_r32_imm8(arg1, 1)
        a.call_label("fn_b")
        a.label("a_done")
        a.ret()

        a.label("fn_b")
        a.test_r32_r32(arg1, arg1)
        a.jz_rel8("b_done")
        a.sub_r32_imm8(arg1, 1)
        a.call_label("fn_a")
        a.label("b_done")
        a.ret()
        return a.finish()

    if name == "unresolved_indirect_call":
        a.label("caller")
        a.mov_r32_imm32(arg1, 5)
        a.call_reg(RBX)
        a.add_r32_imm8(RAX, 1)
        a.ret()
        return a.finish()

    if name == "budget_exhaustion_chain":
        # Depth-8 chain exceeding MAX_SUMMARY_DEPTH = 6.
        a.label("caller")
        a.call_label("f1")
        a.ret()

        for k in range(1, 8):
            a.label(f"f{k}")
            a.call_label(f"f{k + 1}")
            a.add_r32_imm8(RAX, 1)
            a.ret()

        a.label("f8")
        a.mov_r32_r32(RAX, arg1)
        a.add_r32_imm8(RAX, 1)
        a.ret()
        return a.finish()

    if name == "opaque_nonfatal_continue":
        # cpuid clobbers rax, rbx, rcx, rdx; leave pointer/value in untouched registers.
        if pe:
            # Win64: rcx is clobbered by cpuid, so use r8 (arg3) and r9.
            a.mov_r32_r32(R9, R8)
            a.cpuid()
            a.mov_r32_mem_disp8(RAX, R8, 4)
            a.add_r32_r32(RAX, R9)
            a.ret()
        else:
            # SysV: rdi (arg1) is untouched by cpuid.
            a.mov_r32_r32(R8, RDI)
            a.cpuid()
            a.mov_r32_mem_disp8(RAX, RDI, 4)
            a.add_r32_r32(RAX, R8)
            a.ret()
        return a.finish()

    if name == "opaque_clobber_barrier":
        # Pre-barrier cmp flags and rcx origin must not cross cpuid barrier.
        a.mov_r64_r64(RCX, arg1)
        a.cmp_r32_r32(R8, R9)
        a.cpuid()
        a.je_rel8("target")
        a.mov_r32_mem_disp8(RAX, RCX, 8)
        a.label("target")
        a.ret()
        return a.finish()

    raise ValueError(f"unknown archetype: {name}")


ARCHETYPES = [
    "shared_callee_diamond",
    "nested_call_chain",
    "five_sequential_calls",
    "arg_pointer_write",
    "competing_alias_write",
    "callee_saved_preservation",
    "self_recursion",
    "mutual_recursion",
    "unresolved_indirect_call",
    "budget_exhaustion_chain",
    "opaque_nonfatal_continue",
    "opaque_clobber_barrier",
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
