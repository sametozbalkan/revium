#!/usr/bin/env python3
"""Generate frozen R4.15.6 x86-64 architectural reference controls.

Pure Python two's-complement oracle, independent of Revium and SLEIGH.
Writes evaluation/r4156/controls.json with deterministic formatting.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MASK16 = (1 << 16) - 1
MASK8 = (1 << 8) - 1

BASE_VA = 0x1000
DEFAULT_FS_BASE = 0x0000_0000_0008_0000

BASE_REGS: dict[str, int] = {
    "RAX": 0x1122_3344_5566_7788,
    "RBX": 0xAABB_CCDD_0011_2233,
    "RCX": 0x0000_0000_0000_0004,
    "RDX": 0xFEED_FACE_CAFE_BABE,
    "RDI": 0x0000_0000_0002_0000,
    "RSI": 0x0000_0000_0000_0003,
    "RBP": 0x0000_0000_0003_0000,
    "RSP": 0x0000_0000_0004_0000,
    "R9": 0x9988_7766_5544_3322,
}

BASE_FLAGS: dict[str, int] = {"CF": 0, "ZF": 0, "SF": 0, "OF": 0}


def hex64(v: int) -> str:
    return f"0x{v & MASK64:016x}"


def s64(v: int) -> int:
    v &= MASK64
    return v - (1 << 64) if v & (1 << 63) else v


def s32(v: int) -> int:
    v &= MASK32
    return v - (1 << 32) if v & (1 << 31) else v


def le_bytes(val: int, size: int) -> list[int]:
    return list((val & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))


def add_flags(a: int, b: int, bits: int) -> tuple[int, dict[str, int]]:
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    full = ua + ub
    res = full & mask
    cf = 1 if full > mask else 0
    zf = 1 if res == 0 else 0
    sf = 1 if (res & sign) else 0
    of = 1 if ((~(ua ^ ub)) & (ua ^ res) & sign) else 0
    return res, {"CF": cf, "ZF": zf, "SF": sf, "OF": of}


def sub_flags(a: int, b: int, bits: int) -> tuple[int, dict[str, int]]:
    mask = (1 << bits) - 1
    sign = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    res = (ua - ub) & mask
    cf = 1 if ua < ub else 0
    zf = 1 if res == 0 else 0
    sf = 1 if (res & sign) else 0
    of = 1 if (((ua ^ ub) & (ua ^ res)) & sign) else 0
    return res, {"CF": cf, "ZF": zf, "SF": sf, "OF": of}


def make_vector(
    label: str,
    *,
    regs_in: dict[str, int] | None = None,
    flags_in: dict[str, int] | None = None,
    mem_in: dict[int, list[int]] | None = None,
    regs_out: dict[str, int] | None = None,
    flags_out: dict[str, int | None] | None = None,
    mem_reads: list[dict[str, Any]] | None = None,
    mem_writes: list[dict[str, Any]] | None = None,
    next_rip: int,
    fs_base: int = DEFAULT_FS_BASE,
    notes: str | None = None,
) -> dict[str, Any]:
    rin = dict(BASE_REGS)
    if regs_in:
        rin.update(regs_in)
    fin = dict(BASE_FLAGS)
    if flags_in:
        fin.update(flags_in)
    rout = dict(rin)
    if regs_out:
        rout.update(regs_out)
    fout: dict[str, int | None] = dict(fin)
    if flags_out:
        fout.update(flags_out)
    mem_map = {}
    if mem_in:
        for addr, raw in sorted(mem_in.items()):
            mem_map[hex64(addr)] = "".join(f"{b:02x}" for b in raw)
    out: dict[str, Any] = {
        "label": label,
        "fs_base": hex64(fs_base),
        "regs_in": {k: hex64(v) for k, v in rin.items()},
        "flags_in": fin,
        "mem_in": mem_map,
        "expected": {
            "regs": {k: hex64(v) for k, v in rout.items()},
            "flags": fout,
            "mem_reads": mem_reads or [],
            "mem_writes": mem_writes or [],
            "next_rip": hex64(next_rip),
        },
    }
    if notes:
        out["notes"] = notes
    return out


def build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add_case(
        cid: str,
        category: str,
        bytes_hex: str,
        mnemonic: str,
        kind: str,
        vectors: list[dict[str, Any]],
        note: str = "",
    ) -> None:
        raw = bytes.fromhex(bytes_hex)
        cases.append(
            {
                "id": cid,
                "category": category,
                "va": hex64(BASE_VA),
                "bytes": bytes_hex.lower().replace(" ", ""),
                "expected_len": len(raw) if kind != "reject_truncated" else 0,
                "input_len": len(raw),
                "mnemonic": mnemonic,
                "kind": kind,
                "vectors": vectors,
                "note": note,
            }
        )

    # --- Category A: R4.15.2 continuity (8 positive) ---
    add_case(
        "copy64",
        "r4152_core",
        "4889d8",
        "mov rax, rbx",
        "semantic",
        [
            make_vector(
                "basic",
                flags_in={"CF": 1, "ZF": 1, "SF": 0, "OF": 1},
                regs_out={"RAX": BASE_REGS["RBX"]},
                next_rip=BASE_VA + 3,
            )
        ],
    )

    add32_vecs = []
    for label, a, b in [
        ("normal_dirty_hi", 0x1122_3344_0000_0010, 0xAAAA_BBBB_0000_0022),
        ("carry_zero", 0xDEAD_BEEF_FFFF_FFFF, 0x0000_0000_0000_0001),
        ("signed_overflow", 0x5555_5555_7FFF_FFFF, 0x0000_0000_0000_0001),
    ]:
        res, fl = add_flags(a, b, 32)
        add32_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": a, "RBX": b},
                regs_out={"RAX": res},  # 32-bit write zeroes upper 32 bits
                flags_out=fl,
                next_rip=BASE_VA + 2,
            )
        )
    add_case("add32", "r4152_core", "01d8", "add eax, ebx", "semantic", add32_vecs)

    sub64_vecs = []
    for label, a, b in [
        ("normal", 0x0000_0001_0000_0100, 0x0000_0000_0000_0040),
        ("borrow", 0x0000_0000_0000_0000, 0x0000_0000_0000_0001),
        ("signed_overflow", 0x8000_0000_0000_0000, 0x0000_0000_0000_0001),
        ("equal", 0x1234_5678_9ABC_DEF0, 0x1234_5678_9ABC_DEF0),
    ]:
        res, fl = sub_flags(a, b, 64)
        sub64_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": a, "RBX": b},
                regs_out={"RAX": res},
                flags_out=fl,
                next_rip=BASE_VA + 3,
            )
        )
    add_case("sub64", "r4152_core", "4829d8", "sub rax, rbx", "semantic", sub64_vecs)

    cmp32_vecs = []
    for label, a, b in [
        ("equal_preserves_hi", 0xDEAD_BEEF_0000_0042, 0x1111_2222_0000_0042),
        ("unsigned_less", 0xCAFE_BABE_0000_0010, 0x0000_0000_0000_0020),
        ("signed_overflow", 0x1234_5678_8000_0000, 0x0000_0000_0000_0001),
    ]:
        _, fl = sub_flags(a, b, 32)
        cmp32_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": a, "RBX": b},
                regs_out={"RAX": a},  # upper and lower bits untouched
                flags_out=fl,
                next_rip=BASE_VA + 2,
            )
        )
    add_case("compare32", "r4152_core", "39d8", "cmp eax, ebx", "semantic", cmp32_vecs)

    load64_val = 0x0102_0304_0506_0708
    add_case(
        "load64",
        "r4152_core",
        "488b4708",
        "mov rax, qword ptr [rdi+0x8]",
        "semantic",
        [
            make_vector(
                "basic",
                mem_in={0x20008: le_bytes(load64_val, 8)},
                regs_out={"RAX": load64_val},
                mem_reads=[{"addr": hex64(0x20008), "size": 8, "value": hex64(load64_val)}],
                next_rip=BASE_VA + 4,
            )
        ],
    )

    add_case(
        "store32",
        "r4152_core",
        "894704",
        "mov dword ptr [rdi+0x4], eax",
        "semantic",
        [
            make_vector(
                "basic",
                mem_in={0x20004: le_bytes(0xDEAD_BEEF, 4)},
                mem_writes=[
                    {
                        "addr": hex64(0x20004),
                        "size": 4,
                        "value": hex64(BASE_REGS["RAX"] & MASK32),
                    }
                ],
                next_rip=BASE_VA + 3,
            )
        ],
    )

    add_case(
        "address64",
        "r4152_core",
        "488d44f718",
        "lea rax, [rdi+rsi*8+0x18]",
        "semantic",
        [
            make_vector(
                "no_mem_access",
                regs_out={"RAX": (BASE_REGS["RDI"] + BASE_REGS["RSI"] * 8 + 0x18) & MASK64},
                next_rip=BASE_VA + 5,
            )
        ],
        note="Address arithmetic only; zero memory reads or writes permitted.",
    )

    neg32_val = 0x89AB_CDEF
    add_case(
        "negative32",
        "r4152_core",
        "8b47fc",
        "mov eax, dword ptr [rdi-0x4]",
        "semantic",
        [
            make_vector(
                "signed_disp_zext",
                mem_in={0x1FFFC: le_bytes(neg32_val, 4)},
                regs_out={"RAX": neg32_val},
                mem_reads=[{"addr": hex64(0x1FFFC), "size": 4, "value": hex64(neg32_val)}],
                next_rip=BASE_VA + 3,
            )
        ],
    )

    # --- Category B: Register lanes & extensions (6 cases) ---
    add_case(
        "mov8_low",
        "register_lanes",
        "88d8",
        "mov al, bl",
        "semantic",
        [
            make_vector(
                "preserve_upper_56",
                regs_out={"RAX": (BASE_REGS["RAX"] & ~MASK8) | (BASE_REGS["RBX"] & MASK8)},
                next_rip=BASE_VA + 2,
            )
        ],
    )

    add_case(
        "mov8_high",
        "register_lanes",
        "88dc",
        "mov ah, bl",
        "semantic",
        [
            make_vector(
                "preserve_hi48_and_lo8",
                regs_out={
                    "RAX": (BASE_REGS["RAX"] & ~(0xFF << 8))
                    | ((BASE_REGS["RBX"] & MASK8) << 8)
                },
                next_rip=BASE_VA + 2,
            )
        ],
    )

    add_case(
        "mov16",
        "register_lanes",
        "6689d8",
        "mov ax, bx",
        "semantic",
        [
            make_vector(
                "preserve_upper_48",
                regs_out={"RAX": (BASE_REGS["RAX"] & ~MASK16) | (BASE_REGS["RBX"] & MASK16)},
                next_rip=BASE_VA + 3,
            )
        ],
    )

    add_case(
        "movzx32_8",
        "register_lanes",
        "0fb6c3",
        "movzx eax, bl",
        "semantic",
        [
            make_vector(
                "high_bit_byte_zext",
                regs_in={"RAX": 0xFFFF_FFFF_FFFF_FFFF, "RBX": 0x1234_5678_9ABC_DEFF},
                regs_out={"RAX": 0x0000_0000_0000_00FF},
                next_rip=BASE_VA + 3,
            )
        ],
    )

    add_case(
        "movsx64_32",
        "register_lanes",
        "4863c3",
        "movsxd rax, ebx",
        "semantic",
        [
            make_vector(
                "negative_32_sext",
                regs_in={"RBX": 0x0000_0000_8000_0001},
                regs_out={"RAX": 0xFFFF_FFFF_8000_0001},
                next_rip=BASE_VA + 3,
            ),
            make_vector(
                "positive_32_sext",
                regs_in={"RAX": 0xFFFF_FFFF_FFFF_FFFF, "RBX": 0xFFFF_FFFF_7FFF_0002},
                regs_out={"RAX": 0x0000_0000_7FFF_0002},
                next_rip=BASE_VA + 3,
            ),
        ],
    )

    add_case(
        "xor32_self",
        "register_lanes",
        "31c0",
        "xor eax, eax",
        "semantic",
        [
            make_vector(
                "clears_full_rax",
                flags_in={"CF": 1, "ZF": 0, "SF": 1, "OF": 1},
                regs_out={"RAX": 0},
                flags_out={"CF": 0, "ZF": 1, "SF": 0, "OF": 0},
                next_rip=BASE_VA + 2,
            )
        ],
    )

    # --- Category C: Shifts, mul, flags, conditional moves (6 cases) ---
    shl_vecs = [
        # count=4: 0x12345678 << 4 = 0x23456780, last shifted out bit = bit 28 = 1 -> CF=1, OF=undef
        make_vector(
            "count_4",
            regs_in={"RAX": 0xDEAD_BEEF_1234_5678, "RCX": 4},
            regs_out={"RAX": (0x1234_5678 << 4) & MASK32},
            flags_out={"CF": 1, "ZF": 0, "SF": 0, "OF": None},
            next_rip=BASE_VA + 2,
        ),
        # count=1: 0x40000000 << 1 = 0x80000000, CF=0, MSB(res)=1 -> OF = 1 ^ 0 = 1
        make_vector(
            "count_1_of_defined",
            regs_in={"RAX": 0xDEAD_BEEF_4000_0000, "RCX": 1},
            regs_out={"RAX": 0x8000_0000},
            flags_out={"CF": 0, "ZF": 0, "SF": 1, "OF": 1},
            next_rip=BASE_VA + 2,
        ),
        # count=33 -> masks to 1!
        make_vector(
            "count_33_masked_to_1",
            regs_in={"RAX": 0xDEAD_BEEF_8000_0001, "RCX": 33},
            regs_out={"RAX": 0x0000_0002},
            flags_out={"CF": 1, "ZF": 0, "SF": 0, "OF": 1},
            next_rip=BASE_VA + 2,
        ),
        # count=32 -> masks to 0! Flags unchanged. Note hardware vs SDM upper-32 subtlety.
        make_vector(
            "count_32_masked_to_0_flags_preserved",
            regs_in={"RAX": 0xDEAD_BEEF_1234_5678, "RCX": 32},
            flags_in={"CF": 1, "ZF": 1, "SF": 1, "OF": 1},
            regs_out={"RAX": 0x0000_0000_1234_5678},
            flags_out={"CF": 1, "ZF": 1, "SF": 1, "OF": 1},
            next_rip=BASE_VA + 2,
            notes="Hardware x86-64 zeroes RAX[63:32] even when CL&31==0; SDM pseudocode and SLEIGH may preserve RAX[63:32].",
        ),
    ]
    add_case("shl32_cl", "alu_flags_cmov", "d3e0", "shl eax, cl", "semantic", shl_vecs)

    sar_vecs = [
        make_vector(
            "negative_64",
            regs_in={"RAX": 0x8000_0000_0000_0008},
            regs_out={"RAX": (s64(0x8000_0000_0000_0008) >> 4) & MASK64},
            flags_out={"CF": 1, "ZF": 0, "SF": 1, "OF": None},
            next_rip=BASE_VA + 4,
        ),
        make_vector(
            "positive_64",
            regs_in={"RAX": 0x0000_0000_0000_0080},
            regs_out={"RAX": 0x0000_0000_0000_0008},
            flags_out={"CF": 0, "ZF": 0, "SF": 0, "OF": None},
            next_rip=BASE_VA + 4,
        ),
    ]
    add_case("sar64_imm", "alu_flags_cmov", "48c1f804", "sar rax, 4", "semantic", sar_vecs)

    imul_vecs = []
    for label, a, b in [
        ("no_overflow_signed", (-3) & MASK64, 7),
        ("overflow_positive", 0x4000_0000_0000_0000, 4),
        ("overflow_min_neg1", 0x8000_0000_0000_0000, MASK64),
    ]:
        prod = s64(a) * s64(b)
        low64 = prod & MASK64
        ovf = 1 if prod != s64(low64) else 0
        imul_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": a, "RBX": b},
                regs_out={"RAX": low64},
                flags_out={"CF": ovf, "OF": ovf, "ZF": None, "SF": None},
                next_rip=BASE_VA + 4,
            )
        )
    add_case("imul64", "alu_flags_cmov", "480fafc3", "imul rax, rbx", "semantic", imul_vecs)

    add_case(
        "cmove64",
        "alu_flags_cmov",
        "480f44c3",
        "cmove rax, rbx",
        "semantic",
        [
            make_vector(
                "taken_zf1",
                flags_in={"ZF": 1},
                regs_out={"RAX": BASE_REGS["RBX"]},
                next_rip=BASE_VA + 4,
            ),
            make_vector(
                "not_taken_zf0",
                flags_in={"ZF": 0},
                regs_out={"RAX": BASE_REGS["RAX"]},
                next_rip=BASE_VA + 4,
            ),
        ],
    )

    add_case(
        "cmove32",
        "alu_flags_cmov",
        "0f44c3",
        "cmove eax, ebx",
        "semantic",
        [
            make_vector(
                "taken_zf1_zext",
                flags_in={"ZF": 1},
                regs_out={"RAX": BASE_REGS["RBX"] & MASK32},
                next_rip=BASE_VA + 3,
            ),
            make_vector(
                "not_taken_zf0_still_zeroes_hi32",
                flags_in={"ZF": 0},
                regs_out={"RAX": BASE_REGS["RAX"] & MASK32},
                next_rip=BASE_VA + 3,
                notes="Architectural Intel/AMD x86-64 zeroes RAX[63:32] even when ZF=0.",
            ),
        ],
    )

    add_case(
        "test32",
        "alu_flags_cmov",
        "85c0",
        "test eax, eax",
        "semantic",
        [
            make_vector(
                "zero_low_dirty_hi",
                regs_in={"RAX": 0xDEAD_BEEF_0000_0000},
                flags_in={"CF": 1, "ZF": 0, "SF": 1, "OF": 1},
                regs_out={"RAX": 0xDEAD_BEEF_0000_0000},
                flags_out={"CF": 0, "ZF": 1, "SF": 0, "OF": 0},
                next_rip=BASE_VA + 2,
            ),
            make_vector(
                "negative_low",
                regs_in={"RAX": 0x0000_0000_8000_0005},
                flags_in={"CF": 1, "ZF": 1, "SF": 0, "OF": 1},
                regs_out={"RAX": 0x0000_0000_8000_0005},
                flags_out={"CF": 0, "ZF": 0, "SF": 1, "OF": 0},
                next_rip=BASE_VA + 2,
            ),
        ],
    )

    # --- Category D: Memory ALU, stack, CET, RIP/FS addressing (6 cases) ---
    cmp_m32_vecs = []
    for label, mval, eax in [
        ("equal", 0x0000_1C4F, 0x0000_1C4F),
        ("mem_less_unsigned", 0x0000_0010, 0x0000_0020),
    ]:
        _, fl = sub_flags(mval, eax, 32)
        cmp_m32_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": 0xDEAD_BEEF_0000_0000 | eax},
                mem_in={0x20008: le_bytes(mval, 4)},
                flags_out=fl,
                mem_reads=[{"addr": hex64(0x20008), "size": 4, "value": hex64(mval)}],
                next_rip=BASE_VA + 3,
            )
        )
    add_case(
        "cmp_mem32",
        "memory_and_abi",
        "394708",
        "cmp dword ptr [rdi+0x8], eax",
        "semantic",
        cmp_m32_vecs,
        note="Read-only memory operand; zero memory writes.",
    )

    add_m32_vecs = []
    for label, mval, eax in [
        ("normal", 0x0000_0100, 0x0000_0025),
        ("wrap_carry", 0xFFFF_FFF0, 0x0000_0020),
    ]:
        res, fl = add_flags(mval, eax, 32)
        add_m32_vecs.append(
            make_vector(
                label,
                regs_in={"RAX": 0x1122_3344_0000_0000 | eax},
                mem_in={0x20008: le_bytes(mval, 4)},
                flags_out=fl,
                mem_reads=[{"addr": hex64(0x20008), "size": 4, "value": hex64(mval)}],
                mem_writes=[{"addr": hex64(0x20008), "size": 4, "value": hex64(res)}],
                next_rip=BASE_VA + 3,
            )
        )
    add_case(
        "add_mem32",
        "memory_and_abi",
        "014708",
        "add dword ptr [rdi+0x8], eax",
        "semantic",
        add_m32_vecs,
        note="Read-modify-write 4-byte memory operand.",
    )

    add_case(
        "push_rbx",
        "memory_and_abi",
        "53",
        "push rbx",
        "semantic",
        [
            make_vector(
                "decrement_and_store",
                regs_out={"RSP": BASE_REGS["RSP"] - 8},
                mem_writes=[
                    {
                        "addr": hex64(BASE_REGS["RSP"] - 8),
                        "size": 8,
                        "value": hex64(BASE_REGS["RBX"]),
                    }
                ],
                next_rip=BASE_VA + 1,
            )
        ],
    )

    add_case(
        "endbr64",
        "memory_and_abi",
        "f30f1efa",
        "endbr64",
        "semantic",
        [
            make_vector(
                "architectural_nop",
                flags_in={"CF": 1, "ZF": 0, "SF": 1, "OF": 0},
                next_rip=BASE_VA + 4,
            )
        ],
        note="Intel CET indirect branch landing pad; 14/52 incomplete Lua/minigzip selections stop here locally.",
    )

    rip_val = 0x1234_5678
    add_case(
        "rip_load32",
        "memory_and_abi",
        "8b0510000000",
        "mov eax, dword ptr [rip+0x10]",
        "semantic",
        [
            make_vector(
                "next_ip_plus_10",
                mem_in={BASE_VA + 6 + 0x10: le_bytes(rip_val, 4)},
                regs_out={"RAX": rip_val},
                mem_reads=[
                    {"addr": hex64(BASE_VA + 6 + 0x10), "size": 4, "value": hex64(rip_val)}
                ],
                next_rip=BASE_VA + 6,
            )
        ],
    )

    canary_val = 0xCA11_AB1E_5A5A_5A5A
    add_case(
        "fs_load64",
        "memory_and_abi",
        "64488b042528000000",
        "mov rax, qword ptr fs:[0x28]",
        "semantic",
        [
            make_vector(
                "fs_base_plus_28",
                mem_in={DEFAULT_FS_BASE + 0x28: le_bytes(canary_val, 8)},
                regs_out={"RAX": canary_val},
                mem_reads=[
                    {
                        "addr": hex64(DEFAULT_FS_BASE + 0x28),
                        "size": 8,
                        "value": hex64(canary_val),
                    }
                ],
                next_rip=BASE_VA + 9,
            )
        ],
        note="TLS/canary read; must incorporate FS_OFFSET/FS_BASE, never bare RAM [0x28].",
    )

    # --- Category E: Real-binary Lua/minigzip blocker pack (6 cases) ---
    cmp64_vecs = []
    for label, mval in [("zero", 0), ("negative", 0xFFFF_FFFF_FFFF_FFFF)]:
        _, fl = sub_flags(mval, 0, 64)
        cmp64_vecs.append(
            make_vector(
                label,
                mem_in={0x20040: le_bytes(mval, 8)},
                flags_out=fl,
                mem_reads=[{"addr": hex64(0x20040), "size": 8, "value": hex64(mval)}],
                next_rip=BASE_VA + 5,
            )
        )
    add_case(
        "cmp_mem64_imm8",
        "real_binary_blockers",
        "48837f4000",
        "cmp qword ptr [rdi+0x40], 0",
        "semantic",
        cmp64_vecs,
        note="First opaque site in minigzip deflateResetKeep / deflateSetHeader / inflateCodesUsed.",
    )

    res64, fl64 = add_flags(0x0000_0000_FFFF_FFF8, 0x0000_0000_0000_0010, 64)
    add_case(
        "add_mem64",
        "real_binary_blockers",
        "48014b08",
        "add qword ptr [rbx+0x8], rcx",
        "semantic",
        [
            make_vector(
                "carry_across_32bit_boundary",
                regs_in={"RBX": 0x20000, "RCX": 0x0000_0000_0000_0010},
                mem_in={0x20008: le_bytes(0x0000_0000_FFFF_FFF8, 8)},
                flags_out=fl64,
                mem_reads=[
                    {"addr": hex64(0x20008), "size": 8, "value": hex64(0x0000_0000_FFFF_FFF8)}
                ],
                mem_writes=[{"addr": hex64(0x20008), "size": 8, "value": hex64(res64)}],
                next_rip=BASE_VA + 4,
            )
        ],
        note="First opaque RMW site in minigzip gz_skip.constprop.0.",
    )

    r9_val = 0xF00D_CAFE
    add_case(
        "load32_r9d_disp32",
        "real_binary_blockers",
        "448b8fb4140000",
        "mov r9d, dword ptr [rdi+0x14b4]",
        "semantic",
        [
            make_vector(
                "rex_r_upper_bank_zext",
                mem_in={0x214B4: le_bytes(r9_val, 4)},
                regs_out={"R9": r9_val},
                mem_reads=[{"addr": hex64(0x214B4), "size": 4, "value": hex64(r9_val)}],
                next_rip=BASE_VA + 7,
            )
        ],
        note="Blocker in pqdownheap; tests REX.R upper bank (R9D) + disp32 + 32->64 zero-extend.",
    )

    add_case(
        "lea32_rbp",
        "real_binary_blockers",
        "8d7c2d00",
        "lea edi, [rbp+rbp]",
        "semantic",
        [
            make_vector(
                "zero_extend_32bit_lea",
                regs_in={"RDI": 0xDEAD_BEEF_1111_2222, "RBP": 0x0000_0001_4000_0005},
                regs_out={"RDI": (2 * 0x4000_0005) & MASK32},
                next_rip=BASE_VA + 4,
            )
        ],
        note="Blocker in gz_init; 32-bit LEA zeroes upper 32 bits of RDI with zero memory accesses.",
    )

    add_case(
        "store64_rsp_sib",
        "real_binary_blockers",
        "4889542408",
        "mov qword ptr [rsp+0x8], rdx",
        "semantic",
        [
            make_vector(
                "rsp_sib_store",
                mem_writes=[
                    {
                        "addr": hex64(BASE_REGS["RSP"] + 8),
                        "size": 8,
                        "value": hex64(BASE_REGS["RDX"]),
                    }
                ],
                next_rip=BASE_VA + 5,
            )
        ],
        note="Blocker in luaL_fileresult; SIB index=4 (none), base=4 (RSP).",
    )

    add_case(
        "branch_ja",
        "real_binary_blockers",
        "7710",
        "ja 0x1012",
        "semantic",
        [
            make_vector("taken_cf0_zf0", flags_in={"CF": 0, "ZF": 0}, next_rip=BASE_VA + 2 + 0x10),
            make_vector("not_taken_cf1", flags_in={"CF": 1, "ZF": 0}, next_rip=BASE_VA + 2),
            make_vector("not_taken_zf1", flags_in={"CF": 0, "ZF": 1}, next_rip=BASE_VA + 2),
        ],
        note="Blocker in luaK_exp2val; tests CBRANCH semantics and PC-relative target.",
    )

    # --- Category F: Negative, truncated, invalid-operand & opaque controls (8 cases) ---
    add_case(
        "neg_prefix_only",
        "negative_controls",
        "48",
        "<incomplete prefix>",
        "reject_truncated",
        [],
        note="Lone REX.W prefix; must fail decode or be length-rejected.",
    )
    add_case(
        "neg_truncated_disp",
        "negative_controls",
        "488b47",
        "<truncated disp8>",
        "reject_truncated",
        [],
        note="MOV RAX, [RDI+disp8] missing displacement byte; must fail decode.",
    )
    add_case(
        "neg_truncated_imm",
        "negative_controls",
        "4881c00102",
        "<truncated imm32>",
        "reject_truncated",
        [],
        note="ADD RAX, imm32 missing 2 immediate bytes; must fail decode.",
    )
    add_case(
        "neg_invalid_ud2",
        "negative_controls",
        "0f0b",
        "ud2",
        "opaque_trap",
        [],
        note="Valid 2-byte trap (#UD); must emit CALLOTHER/trap/opaque, never silent NOP.",
    )
    add_case(
        "neg_invalid_lock_mov",
        "negative_controls",
        "f04889d8",
        "<illegal lock mov>",
        "reject_illegal",
        [],
        note="Architecturally #UD: LOCK prefix illegal on register-register MOV.",
    )
    add_case(
        "neg_invalid_lea_reg",
        "negative_controls",
        "488dc0",
        "<illegal lea mod=11>",
        "reject_illegal",
        [],
        note="Architecturally #UD: LEA with mod=11 register operand (Wazabin #14 class control).",
    )
    add_case(
        "neg_syscall",
        "negative_controls",
        "0f05",
        "syscall",
        "opaque_system",
        [],
        note="OS transition; must emit CALLOTHER/opaque, never silent NOP.",
    )
    add_case(
        "neg_cpuid",
        "negative_controls",
        "0fa2",
        "cpuid",
        "opaque_system",
        [],
        note="Hardware-dependent instruction; must emit CALLOTHER/opaque, never silent NOP.",
    )

    return cases


def main() -> None:
    cases = build_cases()
    assert len(cases) == 40, f"expected 40 cases, got {len(cases)}"
    payload = {
        "schema": "revium-r4156-controls-v1",
        "mode": {"longMode": 1, "addrsize": 2, "opsize": 1},
        "base_va": hex64(BASE_VA),
        "case_count": len(cases),
        "vector_count": sum(len(c["vectors"]) for c in cases),
        "cases": cases,
    }
    out_path = Path(__file__).with_name("controls.json")
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({payload['case_count']} cases, {payload['vector_count']} vectors)")


if __name__ == "__main__":
    main()
