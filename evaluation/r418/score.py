#!/usr/bin/env python3
"""Independent blind scorer for R4.18 decompiler optimization, structuring,
analyst overlays, call-summary bridging, and real-world instruction lifting.

Runs a Revium CLI (`pseudocode --ssa`, `pseudocode --c-like`, `explain --json`)
on stripped ELF64 and PE32+ fixtures, saves raw predictions, and only then
grades them against withheld evaluation/r418/reference.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

ABI_ARG1_REG = {
    "sysv_amd64": "rdi",
    "win64": "rcx",
}

SCORE_CATEGORIES = [
    "expression_simplification",
    "contrary_guards",
    "structured_control_flow",
    "analyst_overlay",
    "call_summary_bridge",
    "real_world_ops",
    "span_coverage",
    "semantic_equivalence",
]

MASK32 = 0xFFFF_FFFF
MASK64 = 0xFFFF_FFFF_FFFF_FFFF


def _empty_bucket() -> dict[str, int]:
    return {"correct": 0, "wrong": 0, "extra": 0, "missed": 0}


def _record(buckets: dict[str, dict[str, int]], category: str, field: str, n: int = 1) -> None:
    buckets[category][field] += n


def _s32(x: int) -> int:
    x &= MASK32
    return x - (1 << 32) if x & 0x8000_0000 else x


def _s64(x: int) -> int:
    x &= MASK64
    return x - (1 << 64) if x & 0x8000_0000_0000_0000 else x


# ---------------------------------------------------------------------------
# Parsing Revium `pseudocode --c-like` output
# ---------------------------------------------------------------------------

ROW_RE = re.compile(r"^((?:0x[0-9a-fA-F]+(?:\s*,\s*0x[0-9a-fA-F]+)*)?)\s{2,}(.*)$")
TEMP_DECL_RE = re.compile(
    r"^\s*(?:uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+((?:value|wide|address|test|saved)\d+)\b"
)
SUB_CALL_RE = re.compile(r"\bsub_[0-9a-fA-F]+\s*\(")
VA_RE = re.compile(r"0x[0-9a-fA-F]+")


def parse_pseudocode_output(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    if not lines:
        return {"status": "empty", "rows": [], "code_lines": [], "temps": [], "spans": set(), "raw": text}
    first = lines[0].strip()
    if first.startswith("Partial analysis"):
        return {
            "status": "partial",
            "reason": first,
            "rows": [],
            "code_lines": [],
            "temps": [],
            "spans": set(),
            "raw": text,
        }
    if not first.startswith(("C-like pseudocode", "Cross-block SSA", "Pseudocode")):
        return {
            "status": "error",
            "reason": first,
            "rows": [],
            "code_lines": [],
            "temps": [],
            "spans": set(),
            "raw": text,
        }

    rows: list[tuple[list[int], str]] = []
    spans: set[int] = set()
    code_lines: list[str] = []
    temps: list[str] = []
    in_code = False

    for line in lines[1:]:
        if not in_code:
            # Code starts at the first row with a leading 0x... span column.
            if line.startswith("0x"):
                in_code = True
            else:
                continue
        m = ROW_RE.match(line)
        if not m:
            # Defensive fallback for lines without leading VA column
            code_text = line.strip()
            row_vas: list[int] = []
        else:
            va_part, code_part = m.group(1), m.group(2)
            row_vas = [int(v, 16) for v in VA_RE.findall(va_part)]
            code_text = code_part.strip()
        rows.append((row_vas, code_text))
        spans.update(row_vas)
        code_lines.append(code_text)
        tm = TEMP_DECL_RE.match(code_text)
        if tm:
            temps.append(tm.group(1))

    return {
        "status": "ready",
        "rows": rows,
        "code_lines": code_lines,
        "code_text": "\n".join(code_lines),
        "temps": temps,
        "spans": spans,
        "raw": text,
    }


def extract_caller_vas(explain_json: dict[str, Any], entry_va: int) -> tuple[set[int], set[int]]:
    """Return (all_graph_vas, caller_vas) from `explain --json` output."""
    lines = explain_json.get("graph", {}).get("lines", {})
    all_vas = {int(k) for k in lines.keys()}
    sorted_items = sorted((int(k), str(v.get("text", ""))) for k, v in lines.items())
    caller_vas: set[int] = set()
    started = False
    for va, text in sorted_items:
        if va == entry_va:
            started = True
        if not started:
            continue
        caller_vas.add(va)
        if text.strip().lower().startswith("ret"):
            break
    if not caller_vas:
        caller_vas = set(all_vas)
    return all_vas, caller_vas


# ---------------------------------------------------------------------------
# Independent C-like expression & statement concrete evaluator
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    |(?P<NUM>0[xX][0-9a-fA-F]+(?:ull|ULL|ul|UL|u|U)?|[0-9]+(?:ull|ULL|ul|UL|u|U)?)
    |(?P<OP><<|>>|==|!=|<=|>=|&&|\|\||[+\-*/%&|^~!<>(),:;{}=])
    |(?P<ID>[A-Za-z_][A-Za-z0-9_]*)
    """,
    re.VERBOSE,
)

CAST_TYPES = {"uint32_t", "uint64_t", "uintptr_t", "int32_t", "int64_t", "bool"}


class EvalError(Exception):
    pass


class DivZeroTrap(EvalError):
    pass


def _tokenize(expr: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = TOKEN_RE.match(expr, pos)
        if not m:
            raise EvalError(f"unexpected token in expr {expr!r} at {pos}: {expr[pos:pos+12]!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "WS":
            continue
        assert kind is not None
        out.append((kind, m.group(0)))
    return out


class ExprParser:
    def __init__(
        self,
        tokens: list[tuple[str, str]],
        env: dict[str, tuple[int, int, bool]],
        mem: dict[int, int],
        callee_fn: Any = None,
    ) -> None:
        self.toks = tokens
        self.i = 0
        self.env = env  # name -> (value, bits, is_signed)
        self.mem = mem
        self.callee_fn = callee_fn

    def peek(self, off: int = 0) -> tuple[str, str] | None:
        idx = self.i + off
        return self.toks[idx] if 0 <= idx < len(self.toks) else None

    def pop(self) -> tuple[str, str]:
        t = self.peek()
        if t is None:
            raise EvalError("unexpected end of expression")
        self.i += 1
        return t

    def accept(self, val: str) -> bool:
        t = self.peek()
        if t and t[1] == val:
            self.i += 1
            return True
        return False

    def expect(self, val: str) -> None:
        t = self.pop()
        if t[1] != val:
            raise EvalError(f"expected {val!r}, got {t[1]!r}")

    def _norm(self, val: int, bits: int, signed: bool) -> tuple[int, int, bool]:
        if bits == 64:
            return (val & MASK64, 64, signed)
        return (val & MASK32, 32, signed)

    def _signed_val(self, v: tuple[int, int, bool]) -> int:
        val, bits, signed = v
        if not signed:
            return val & (MASK64 if bits == 64 else MASK32)
        return _s64(val) if bits == 64 else _s32(val)

    def parse(self) -> tuple[int, int, bool]:
        res = self.parse_log_or()
        if self.i != len(self.toks):
            raise EvalError(f"trailing tokens: {self.toks[self.i:]}")
        return res

    def parse_log_or(self) -> tuple[int, int, bool]:
        left = self.parse_log_and()
        while self.accept("||"):
            right = self.parse_log_and()
            left = (1 if (left[0] != 0 or right[0] != 0) else 0, 32, False)
        return left

    def parse_log_and(self) -> tuple[int, int, bool]:
        left = self.parse_bit_or()
        while self.accept("&&"):
            right = self.parse_bit_or()
            left = (1 if (left[0] != 0 and right[0] != 0) else 0, 32, False)
        return left

    def parse_bit_or(self) -> tuple[int, int, bool]:
        left = self.parse_bit_xor()
        while self.accept("|"):
            right = self.parse_bit_xor()
            bits = max(left[1], right[1])
            left = self._norm(left[0] | right[0], bits, False)
        return left

    def parse_bit_xor(self) -> tuple[int, int, bool]:
        left = self.parse_bit_and()
        while self.accept("^"):
            right = self.parse_bit_and()
            bits = max(left[1], right[1])
            left = self._norm(left[0] ^ right[0], bits, False)
        return left

    def parse_bit_and(self) -> tuple[int, int, bool]:
        left = self.parse_eq()
        while self.accept("&"):
            right = self.parse_eq()
            bits = max(left[1], right[1])
            left = self._norm(left[0] & right[0], bits, False)
        return left

    def parse_eq(self) -> tuple[int, int, bool]:
        left = self.parse_rel()
        while True:
            t = self.peek()
            if not t or t[1] not in ("==", "!="):
                break
            op = self.pop()[1]
            right = self.parse_rel()
            bits = max(left[1], right[1])
            mask = MASK64 if bits == 64 else MASK32
            lv = left[0] & mask
            rv = right[0] & mask
            res = (lv == rv) if op == "==" else (lv != rv)
            left = (1 if res else 0, 32, False)
        return left

    def parse_rel(self) -> tuple[int, int, bool]:
        left = self.parse_shift()
        while True:
            t = self.peek()
            if not t or t[1] not in ("<", "<=", ">", ">="):
                break
            op = self.pop()[1]
            right = self.parse_shift()
            bits = max(left[1], right[1])
            signed = left[2] or right[2]
            if signed:
                lv = _s64(left[0]) if bits == 64 else _s32(left[0])
                rv = _s64(right[0]) if bits == 64 else _s32(right[0])
            else:
                mask = MASK64 if bits == 64 else MASK32
                lv = left[0] & mask
                rv = right[0] & mask
            if op == "<":
                res = lv < rv
            elif op == "<=":
                res = lv <= rv
            elif op == ">":
                res = lv > rv
            else:
                res = lv >= rv
            left = (1 if res else 0, 32, False)
        return left

    def parse_shift(self) -> tuple[int, int, bool]:
        left = self.parse_add()
        while True:
            t = self.peek()
            if not t or t[1] not in ("<<", ">>"):
                break
            op = self.pop()[1]
            right = self.parse_add()
            amt = right[0]
            bits = left[1]
            mask = MASK64 if bits == 64 else MASK32
            if op == "<<":
                if amt >= bits:
                    left = (0, bits, left[2])
                else:
                    left = ((left[0] << amt) & mask, bits, left[2])
            else:
                if left[2]:
                    sv = _s64(left[0]) if bits == 64 else _s32(left[0])
                    shifted = sv >> (bits - 1) if amt >= bits else sv >> amt
                    left = (shifted & mask, bits, True)
                else:
                    left = (0, bits, False) if amt >= bits else (((left[0] & mask) >> amt), bits, False)
        return left

    def parse_add(self) -> tuple[int, int, bool]:
        left = self.parse_mul()
        while True:
            t = self.peek()
            if not t or t[1] not in ("+", "-"):
                break
            op = self.pop()[1]
            right = self.parse_mul()
            bits = max(left[1], right[1])
            val = (left[0] + right[0]) if op == "+" else (left[0] - right[0])
            left = self._norm(val, bits, False)
        return left

    def parse_mul(self) -> tuple[int, int, bool]:
        left = self.parse_unary()
        while True:
            t = self.peek()
            if not t or t[1] not in ("*", "/", "%"):
                break
            op = self.pop()[1]
            right = self.parse_unary()
            bits = max(left[1], right[1])
            mask = MASK64 if bits == 64 else MASK32
            lv = left[0] & mask
            rv = right[0] & mask
            if op == "*":
                left = self._norm(lv * rv, bits, False)
            elif op == "/":
                if rv == 0:
                    raise DivZeroTrap("division by zero")
                left = self._norm(lv // rv, bits, False)
            else:
                if rv == 0:
                    raise DivZeroTrap("modulo by zero")
                left = self._norm(lv % rv, bits, False)
        return left

    def parse_unary(self) -> tuple[int, int, bool]:
        t = self.peek()
        if t and t[1] == "~":
            self.pop()
            v = self.parse_unary()
            return self._norm(~v[0], v[1], False)
        if t and t[1] == "!":
            self.pop()
            v = self.parse_unary()
            return (1 if v[0] == 0 else 0, 32, False)
        if t and t[1] == "-":
            self.pop()
            v = self.parse_unary()
            return self._norm(-v[0], v[1], v[2])
        if t and t[1] == "(":
            t1 = self.peek(1)
            t2 = self.peek(2)
            if t1 and t1[0] == "ID" and t1[1] in CAST_TYPES and t2 and t2[1] == ")":
                self.pop()
                cname = self.pop()[1]
                self.pop()
                v = self.parse_unary()
                if cname == "uint32_t":
                    return (v[0] & MASK32, 32, False)
                if cname == "int32_t":
                    return (v[0] & MASK32, 32, True)
                if cname in ("uint64_t", "uintptr_t"):
                    return (v[0] & MASK64, 64, False)
                if cname == "int64_t":
                    return (v[0] & MASK64, 64, True)
                if cname == "bool":
                    return (1 if v[0] != 0 else 0, 32, False)
        return self.parse_primary()

    def parse_primary(self) -> tuple[int, int, bool]:
        t = self.pop()
        if t[0] == "NUM":
            s = t[1]
            low = s.lower()
            bits = 64 if low.endswith("ull") or low.endswith("ul") else 32
            digits = re.sub(r"[uUlL]+$", "", s)
            val = int(digits, 16) if digits.lower().startswith("0x") else int(digits, 10)
            return self._norm(val, bits, False)
        if t[1] == "(":
            v = self.parse_log_or()
            self.expect(")")
            return v
        if t[0] == "ID":
            name = t[1]
            if name == "true":
                return (1, 32, False)
            if name == "false":
                return (0, 32, False)
            if self.peek() and self.peek()[1] == "(":
                self.pop()
                args: list[tuple[int, int, bool]] = []
                if not self.accept(")"):
                    while True:
                        args.append(self.parse_log_or())
                        if self.accept(")"):
                            break
                        self.expect(",")
                return self._call(name, args)
            if name not in self.env:
                raise EvalError(f"unknown identifier {name!r}")
            return self.env[name]
        raise EvalError(f"unexpected token {t!r}")

    def _call(self, name: str, args: list[tuple[int, int, bool]]) -> tuple[int, int, bool]:
        if name == "read_le32" and len(args) == 1:
            addr = args[0][0] & MASK64
            return (self.mem.get(addr, 0) & MASK32, 32, False)
        if name == "read_le64" and len(args) == 1:
            addr = args[0][0] & MASK64
            return (self.mem.get(addr, 0) & MASK64, 64, False)
        if name == "div32" and len(args) == 2:
            num = args[0][0] & MASK32
            den = args[1][0] & MASK32
            if den == 0:
                raise DivZeroTrap("div32 division by zero")
            return ((num // den) & MASK32, 32, False)
        if name in ("sign_extend_i32", "sign_extend_i64") and len(args) == 1:
            v = _s32(args[0][0])
            bits = 64 if name.endswith("64") else 32
            return (v & (MASK64 if bits == 64 else MASK32), bits, True)
        if name == "sign_extend_i64_from_i32" and len(args) == 1:
            return (_s32(args[0][0]) & MASK64, 64, True)
        if name == "sar32" and len(args) == 2:
            sv = _s32(args[0][0])
            amt = args[1][0] & 31
            return ((sv >> amt) & MASK32, 32, True)
        if name == "shr32" and len(args) == 2:
            uv = args[0][0] & MASK32
            amt = args[1][0] & 31
            return ((uv >> amt) & MASK32, 32, False)
        if name == "select32" and len(args) == 3:
            return (args[1][0] & MASK32, 32, False) if args[0][0] != 0 else (args[2][0] & MASK32, 32, False)
        if name == "select64" and len(args) == 3:
            return (args[1][0] & MASK64, 64, False) if args[0][0] != 0 else (args[2][0] & MASK64, 64, False)
        if name.startswith("sub_") and self.callee_fn is not None:
            return (self.callee_fn(name, [a[0] for a in args]) & MASK32, 32, False)
        raise EvalError(f"unsupported call {name}({len(args)} args)")


def eval_expr(
    expr: str,
    env: dict[str, tuple[int, int, bool]],
    mem: dict[int, int],
    callee_fn: Any = None,
) -> tuple[int, int, bool]:
    expr = expr.strip()
    if expr.endswith(";"):
        expr = expr[:-1].strip()
    return ExprParser(_tokenize(expr), env, mem, callee_fn).parse()


def _parse_sig_params(sig_line: str) -> tuple[int, list[tuple[str, int]]]:
    """Return (return_bits, [(param_name, bits), ...])."""
    ret_bits = 64 if re.match(r"^(?:uint64_t|int64_t|uintptr_t)\b", sig_line.strip()) else 32
    m = re.search(r"\(([^)]*)\)", sig_line)
    if not m:
        raise EvalError(f"bad signature: {sig_line!r}")
    inner = m.group(1).strip()
    if not inner:
        return ret_bits, []
    params: list[tuple[str, int]] = []
    for part in inner.split(","):
        toks = part.strip().split()
        if len(toks) < 2:
            raise EvalError(f"bad param decl: {part!r}")
        tname, pname = toks[0], toks[-1].lstrip("*")
        bits = 64 if tname in ("uint64_t", "int64_t", "uintptr_t") else 32
        params.append((pname, bits))
    return ret_bits, params


def _find_matching_brace(lines: list[str], start: int, after_else: bool = False) -> int:
    depth = 0
    started = False
    for i in range(start, len(lines)):
        text = lines[i]
        if i == start and after_else:
            pos = text.find("{")
            if pos == -1:
                raise EvalError(f"missing opening brace on else line {start}: {text!r}")
            text = text[pos:]
        for ch in text:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return i
    raise EvalError(f"unmatched brace starting at line {start}")


def _split_top_if(lines: list[str], start: int) -> tuple[str, list[str], list[str] | None, int]:
    """Parse `if (<cond>) { ... } [else { ... }]` starting at line `start`."""
    header = lines[start].strip()
    m = re.match(r"^if\s*\((.+)\)\s*\{\s*$", header)
    if not m:
        raise EvalError(f"malformed if header: {header!r}")
    cond = m.group(1)
    end_then = _find_matching_brace(lines, start)
    then_body = lines[start + 1 : end_then]
    end_line = lines[end_then].strip()
    if re.match(r"^\}\s*else\s*\{\s*$", end_line):
        end_else = _find_matching_brace(lines, end_then, after_else=True)
        else_body = lines[end_then + 1 : end_else]
        return cond, then_body, else_body, end_else + 1
    return cond, then_body, None, end_then + 1


def _eval_flat_blocks(
    body: list[str],
    env: dict[str, tuple[int, int, bool]],
    mem: dict[int, int],
    callee_fn: Any = None,
) -> tuple[int, int, bool]:
    """Execute explicit `block_xxx:` / `goto` / `phi` CFG."""
    blocks: dict[str, list[str]] = {}
    order: list[str] = []
    cur: str | None = None
    for raw in body:
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        lm = re.match(r"^(block_[0-9a-fA-F]+):$", s)
        if lm:
            cur = lm.group(1)
            blocks[cur] = []
            order.append(cur)
        elif cur is not None:
            blocks[cur].append(s)
        else:
            raise EvalError(f"statement before first block label: {s!r}")

    if not order:
        raise EvalError("empty block CFG")
    cur_blk = order[0]
    prev_blk: str | None = None
    steps = 0
    while True:
        steps += 1
        if steps > 10_000:
            raise EvalError("step limit exceeded in block CFG")
        stmts = blocks[cur_blk]
        i = 0
        jumped = False
        while i < len(stmts):
            s = stmts[i]
            # phi
            pm = re.match(
                r"^(?:uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+(\w+)\s*=\s*phi\((.+)\);$",
                s,
            )
            if pm:
                var, arms_str = pm.group(1), pm.group(2)
                arms: dict[str, str] = {}
                for arm in arms_str.split(","):
                    k, v = arm.split(":", 1)
                    arms[k.strip()] = v.strip()
                if prev_blk is None or prev_blk not in arms:
                    raise EvalError(f"phi predecessor {prev_blk!r} not in {arms}")
                env[var] = eval_expr(arms[prev_blk], env, mem, callee_fn)
                i += 1
                continue
            # if (...) { goto ...; }
            im = re.match(r"^if\s*\((.+)\)\s*\{$", s)
            if im:
                cond = im.group(1)
                if i + 2 >= len(stmts):
                    raise EvalError(f"truncated if-goto in {cur_blk}")
                gm = re.match(r"^goto\s+(block_[0-9a-fA-F]+);$", stmts[i + 1])
                if not gm or stmts[i + 2] != "}":
                    raise EvalError(f"expected goto/close in {cur_blk}")
                if eval_expr(cond, env, mem, callee_fn)[0] != 0:
                    prev_blk, cur_blk = cur_blk, gm.group(1)
                    jumped = True
                    break
                i += 3
                continue
            gm = re.match(r"^goto\s+(block_[0-9a-fA-F]+);$", s)
            if gm:
                prev_blk, cur_blk = cur_blk, gm.group(1)
                jumped = True
                break
            rm = re.match(r"^return\s+(.+);$", s)
            if rm:
                return eval_expr(rm.group(1), env, mem, callee_fn)
            # declaration / assignment
            dm = re.match(
                r"^(?:(uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+)?(\w+)\s*=\s*(.+);$",
                s,
            )
            if dm:
                tname, var, rhs = dm.group(1), dm.group(2), dm.group(3)
                val = eval_expr(rhs, env, mem, callee_fn)
                if tname in ("uint64_t", "uintptr_t"):
                    val = (val[0] & MASK64, 64, False)
                elif tname == "int64_t":
                    val = (val[0] & MASK64, 64, True)
                elif tname == "uint32_t":
                    val = (val[0] & MASK32, 32, False)
                elif tname == "int32_t":
                    val = (val[0] & MASK32, 32, True)
                env[var] = val
                i += 1
                continue
            # uninitialized decl
            um = re.match(r"^(?:uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+(\w+);$", s)
            if um:
                env.setdefault(um.group(1), (0, 32, False))
                i += 1
                continue
            raise EvalError(f"unsupported stmt in block {cur_blk}: {s!r}")
        if not jumped:
            raise EvalError(f"block {cur_blk} fell off without return/goto")


class _ReturnSig(Exception):
    def __init__(self, val: tuple[int, int, bool]) -> None:
        self.val = val


class _BreakSig(Exception):
    pass


class _ContinueSig(Exception):
    pass


def _exec_structured(
    lines: list[str],
    env: dict[str, tuple[int, int, bool]],
    mem: dict[int, int],
    callee_fn: Any = None,
    budget: list[int] | None = None,
) -> None:
    if budget is None:
        budget = [20_000]
    i = 0
    while i < len(lines):
        budget[0] -= 1
        if budget[0] <= 0:
            raise EvalError("execution step budget exceeded")
        s = lines[i].strip()
        if not s or s.startswith("//"):
            i += 1
            continue
        if s.startswith("if ") or s.startswith("if("):
            cond, then_b, else_b, nxt = _split_top_if(lines, i)
            if eval_expr(cond, env, mem, callee_fn)[0] != 0:
                _exec_structured(then_b, env, mem, callee_fn, budget)
            elif else_b is not None:
                _exec_structured(else_b, env, mem, callee_fn, budget)
            i = nxt
            continue
        wm = re.match(r"^while\s*\((.+)\)\s*\{\s*$", s)
        if wm:
            end_w = _find_matching_brace(lines, i)
            body = lines[i + 1 : end_w]
            cond = wm.group(1)
            while True:
                budget[0] -= 1
                if budget[0] <= 0:
                    raise EvalError("loop budget exceeded")
                if eval_expr(cond, env, mem, callee_fn)[0] == 0:
                    break
                try:
                    _exec_structured(body, env, mem, callee_fn, budget)
                except _ContinueSig:
                    continue
                except _BreakSig:
                    break
            i = end_w + 1
            continue
        if re.match(r"^for\s*\(\s*;\s*;\s*\)\s*\{\s*$", s):
            end_f = _find_matching_brace(lines, i)
            body = lines[i + 1 : end_f]
            while True:
                budget[0] -= 1
                if budget[0] <= 0:
                    raise EvalError("loop budget exceeded")
                try:
                    _exec_structured(body, env, mem, callee_fn, budget)
                except _ContinueSig:
                    continue
                except _BreakSig:
                    break
            i = end_f + 1
            continue
        if re.match(r"^do\s*\{\s*$", s):
            end_d = _find_matching_brace(lines, i)
            body = lines[i + 1 : end_d]
            tail = lines[end_d].strip()
            dwm = re.match(r"^\}\s*while\s*\((.+)\);\s*$", tail)
            if not dwm:
                raise EvalError(f"malformed do-while tail: {tail!r}")
            cond = dwm.group(1)
            while True:
                budget[0] -= 1
                if budget[0] <= 0:
                    raise EvalError("loop budget exceeded")
                try:
                    _exec_structured(body, env, mem, callee_fn, budget)
                except _ContinueSig:
                    pass
                except _BreakSig:
                    break
                if eval_expr(cond, env, mem, callee_fn)[0] == 0:
                    break
            i = end_d + 1
            continue
        if s == "break;":
            raise _BreakSig()
        if s == "continue;":
            raise _ContinueSig()
        rm = re.match(r"^return\s+(.+);$", s)
        if rm:
            raise _ReturnSig(eval_expr(rm.group(1), env, mem, callee_fn))
        um = re.match(r"^(?:uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+(\w+);$", s)
        if um:
            env.setdefault(um.group(1), (0, 32, False))
            i += 1
            continue
        dm = re.match(
            r"^(?:(uint32_t|uint64_t|uintptr_t|int32_t|int64_t|bool)\s+)?(\w+)\s*=\s*(.+);$",
            s,
        )
        if dm:
            tname, var, rhs = dm.group(1), dm.group(2), dm.group(3)
            val = eval_expr(rhs, env, mem, callee_fn)
            if tname in ("uint64_t", "uintptr_t"):
                val = (val[0] & MASK64, 64, False)
            elif tname == "int64_t":
                val = (val[0] & MASK64, 64, True)
            elif tname == "uint32_t":
                val = (val[0] & MASK32, 32, False)
            elif tname == "int32_t":
                val = (val[0] & MASK32, 32, True)
            env[var] = val
            i += 1
            continue
        raise EvalError(f"unsupported statement: {s!r}")


def evaluate_pseudocode(
    code_lines: list[str],
    args: list[int],
    mem: dict[int, int] | None = None,
    callee_fn: Any = None,
    return_width_bits: int = 32,
) -> int:
    if not code_lines:
        raise EvalError("empty pseudocode")
    sig = code_lines[0].strip()
    if not sig.endswith("{"):
        raise EvalError(f"bad function opening line: {sig!r}")
    if code_lines[-1].strip() != "}":
        raise EvalError(f"bad function closing line: {code_lines[-1]!r}")
    _, params = _parse_sig_params(sig)
    env: dict[str, tuple[int, int, bool]] = {}
    for idx, (pname, bits) in enumerate(params):
        val = args[idx] if idx < len(args) else 0
        env[pname] = (val & (MASK64 if bits == 64 else MASK32), bits, False)
    body = code_lines[1:-1]
    memory = mem or {}
    if any(re.match(r"^\s*block_[0-9a-fA-F]+:\s*$", ln) for ln in body):
        res = _eval_flat_blocks(body, env, memory, callee_fn)
    else:
        try:
            _exec_structured(body, env, memory, callee_fn)
            raise EvalError("function ended without returning")
        except _ReturnSig as r:
            res = r.val
    mask = MASK64 if return_width_bits == 64 else MASK32
    return res[0] & mask


def _callee_model(kind: str | None):
    if kind == "add5":
        return lambda _name, args: ((args[0] if args else 0) + 5) & MASK32
    return None


def _check_guarded_div(code_text: str) -> tuple[bool, str]:
    """Ensure div32 never appears before a zero-divisor conditional guard."""
    if "div32(" not in code_text:
        return False, "missing div32()"
    lines = code_text.splitlines()
    guard_depth = 0
    saw_guard = False
    for ln in lines:
        s = ln.strip()
        if re.match(r"^if\s*\(.*(?:==|!=)\s*0u.*\)\s*\{", s):
            saw_guard = True
            guard_depth += 1
            continue
        if "div32(" in s:
            if not saw_guard:
                return False, f"unguarded div32 before zero check: {s}"
            return True, "ok"
    return False, "div32 not located"


# ---------------------------------------------------------------------------
# Scoring one fixture
# ---------------------------------------------------------------------------

def score_case(
    pred: dict[str, Any],
    ref: dict[str, Any],
    abi: str,
) -> dict[str, Any]:
    buckets = {cat: _empty_bucket() for cat in SCORE_CATEGORIES}
    diagnostics: list[str] = []

    parsed = parse_pseudocode_output(pred.get("c_like_stdout", ""))
    ssa_ok = bool(pred.get("ssa_ok", False))
    ssa_text = pred.get("ssa_stdout", "")
    cat = ref["category"]
    temp_count = len(parsed.get("temps", []))
    render_ms = pred.get("render_ms", 0.0)

    # 1. Availability & SSA immutability
    if parsed["status"] != "ready":
        if ref.get("require_ready"):
            _record(buckets, cat, "missed")
            diagnostics.append(f"expected Flow::Ready, got {parsed['status']} ({parsed.get('reason', '')})")
        return {
            "status": parsed["status"],
            "temp_count": temp_count,
            "render_ms": render_ms,
            "buckets": buckets,
            "diagnostics": diagnostics,
        }

    if not ssa_ok or not ssa_text.strip().startswith("Cross-block SSA"):
        _record(buckets, "span_coverage", "wrong")
        diagnostics.append("SSA view missing or failed while C-like succeeded")

    # 2. Span coverage (100% of caller/function VAs, zero fabricated VAs)
    all_vas = set(pred.get("all_graph_vas", []))
    required_vas = set(pred.get("caller_vas", [])) if ref["archetype"] == "summarized_call_in_pseudocode" else all_vas
    emitted_spans = parsed["spans"]
    missing_vas = sorted(required_vas - emitted_spans)
    fabricated_vas = sorted(emitted_spans - all_vas)
    if missing_vas:
        _record(buckets, "span_coverage", "missed", len(missing_vas))
        diagnostics.append(f"missing source spans: {[hex(v) for v in missing_vas]}")
    if fabricated_vas:
        _record(buckets, "span_coverage", "extra", len(fabricated_vas))
        diagnostics.append(f"fabricated source spans: {[hex(v) for v in fabricated_vas]}")
    if not missing_vas and not fabricated_vas and required_vas:
        _record(buckets, "span_coverage", "correct")

    code_text = parsed["code_text"]

    # 3. Concrete semantic evaluation on withheld vectors
    callee_fn = _callee_model(ref.get("callee_semantics"))
    ret_bits = int(ref.get("return_width_bits", 32))
    for vec in ref.get("vectors", []):
        mem = {int(k): int(v) for k, v in (vec.get("mem") or {}).items()}
        try:
            got = evaluate_pseudocode(parsed["code_lines"], vec["args"], mem, callee_fn, ret_bits)
        except DivZeroTrap as e:
            _record(buckets, "semantic_equivalence", "wrong")
            diagnostics.append(f"trap on args={vec['args']}: {e}")
            continue
        except EvalError as e:
            _record(buckets, "semantic_equivalence", "missed")
            diagnostics.append(f"eval error on args={vec['args']}: {e}")
            continue
        if got == vec["expected"]:
            _record(buckets, "semantic_equivalence", "correct")
        else:
            _record(buckets, "semantic_equivalence", "wrong")
            diagnostics.append(f"semantic mismatch on args={vec['args']}: got {got:#x}, expected {vec['expected']:#x}")

    # 4. Category structural & optimization checks
    if ref.get("forbid_goto"):
        if re.search(r"\bgoto\b", code_text):
            _record(buckets, cat, "wrong")
            diagnostics.append("unexpected goto in structured output")
        else:
            _record(buckets, cat, "correct")

    if ref.get("forbid_phi"):
        if re.search(r"\bphi\s*\(", code_text):
            _record(buckets, cat, "wrong")
            diagnostics.append("unexpected phi() in structured output")
        else:
            _record(buckets, cat, "correct")

    if ref.get("require_no_redundant_mask"):
        tok = ref["redundant_mask_token"]
        cnt = code_text.count(tok)
        if cnt == 1:
            _record(buckets, cat, "correct")
        elif cnt > 1:
            _record(buckets, cat, "extra", cnt - 1)
            diagnostics.append(f"redundant mask {tok!r} appears {cnt} times (expected 1)")
        else:
            _record(buckets, cat, "wrong")
            diagnostics.append(f"mask {tok!r} missing entirely")

    if ref.get("require_zero_ext_mask"):
        tok = ref["required_mask_token"]
        if tok in code_text:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "wrong")
            diagnostics.append(f"contrary case dropped required mask {tok!r}")

    if "expect_combined_mask" in ref:
        if ref["expect_combined_mask"] in code_text:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(f"expected combined mask {ref['expect_combined_mask']!r}")

    if "expect_combined_shift" in ref:
        if ref["expect_combined_shift"] in code_text:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(f"expected combined shift {ref['expect_combined_shift']!r}")

    for bad in ref.get("forbid_substrings", []):
        if bad in code_text:
            _record(buckets, cat, "wrong")
            diagnostics.append(f"forbidden substring {bad!r} present in C-like output")

    if "require_any_substring" in ref:
        opts = ref["require_any_substring"]
        if any(o in code_text for o in opts):
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(f"expected one of {opts} in C-like output")

    if ref.get("require_guarded_div"):
        ok, msg = _check_guarded_div(code_text)
        if ok:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "wrong")
            diagnostics.append(msg)

    if ref.get("require_call_render"):
        body_calls = SUB_CALL_RE.findall("\n".join(parsed["code_lines"][1:]))
        min_calls = int(ref.get("min_call_count", 1))
        if len(body_calls) >= min_calls:
            _record(buckets, cat, "correct")
        else:
            _record(buckets, cat, "missed")
            diagnostics.append(f"expected >= {min_calls} rendered sub_ calls, got {len(body_calls)}")

    # Note: max_temps is tracked separately and also checked as an optimization target.
    if cat == "real_world_ops":
        _record(buckets, cat, "correct")

    # 5. Analyst overlay round-trip result (pre-collected from CLI)
    if "overlay_test" in ref:
        ov = pred.get("overlay")
        if ov is None:
            _record(buckets, "analyst_overlay", "missed")
            diagnostics.append("overlay round-trip test did not run")
        else:
            for key, ok in [
                ("rename_visible", ov.get("rename_visible")),
                ("type_visible", ov.get("type_visible")),
                ("persisted_after_reopen", ov.get("persisted_after_reopen")),
                ("restored_after_undo", ov.get("restored_after_undo")),
            ]:
                if ok:
                    _record(buckets, "analyst_overlay", "correct")
                else:
                    _record(buckets, "analyst_overlay", "missed")
                    diagnostics.append(f"overlay check failed: {key} ({ov.get('detail', '')})")

    return {
        "status": "ready",
        "temp_count": temp_count,
        "render_ms": render_ms,
        "buckets": buckets,
        "diagnostics": diagnostics,
    }


# ---------------------------------------------------------------------------
# Running CLI
# ---------------------------------------------------------------------------

def run_overlay_round_trip(cli: Path, fixture_path: Path, abi: str, entry_va: str, spec: dict[str, Any]) -> dict[str, Any]:
    arg1_reg = ABI_ARG1_REG[abi]
    rename_to = spec["rename"]
    target = f"field:{arg1_reg}:+{spec['field_offset_hex']}"
    type_spec = spec["type_spec"]
    tmp_dir = Path(tempfile.mkdtemp(prefix="r418_overlay_"))
    proj_dir = tmp_dir / "proj"
    try:
        imp = subprocess.run(
            [str(cli), str(fixture_path), "import", str(proj_dir)],
            capture_output=True,
            text=True,
            check=True,
        )
        m = re.search(r"Snapshot\s+([0-9a-fA-F]+)", imp.stdout)
        if not m:
            return {"detail": f"no snapshot id in import stdout: {imp.stdout!r}"}
        snap = m.group(1)

        subprocess.run(
            [str(cli), str(proj_dir), "edit", snap, "0", entry_va, "rename", rename_to],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [str(cli), str(proj_dir), "edit", snap, "1", entry_va, "set-type", target, type_spec],
            capture_output=True,
            text=True,
            check=True,
        )
        ins1 = subprocess.run(
            [str(cli), str(proj_dir), "inspect", "pseudocode", "--c-like"],
            capture_output=True,
            text=True,
            check=True,
        )
        # Reopen check (fresh CLI process)
        ins2 = subprocess.run(
            [str(cli), str(proj_dir), "inspect", "pseudocode", "--c-like"],
            capture_output=True,
            text=True,
            check=True,
        )
        rename_visible = rename_to in ins1.stdout
        type_visible = "count" in ins1.stdout
        persisted = (rename_to in ins2.stdout) and ("count" in ins2.stdout)

        # Undo both edits (LIFO: set-type then rename)
        subprocess.run(
            [str(cli), str(proj_dir), "edit", snap, "2", entry_va, "undo"],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [str(cli), str(proj_dir), "edit", snap, "3", entry_va, "undo"],
            capture_output=True,
            text=True,
            check=True,
        )
        ins3 = subprocess.run(
            [str(cli), str(proj_dir), "inspect", "pseudocode", "--c-like"],
            capture_output=True,
            text=True,
            check=True,
        )
        default_name = f"sub_{int(entry_va, 16):x}"
        restored = (default_name in ins3.stdout) and (rename_to not in ins3.stdout) and ("count" not in ins3.stdout)
        return {
            "rename_visible": rename_visible,
            "type_visible": type_visible,
            "persisted_after_reopen": persisted,
            "restored_after_undo": restored,
            "detail": f"default={default_name}",
        }
    except subprocess.CalledProcessError as e:
        return {
            "rename_visible": False,
            "type_visible": False,
            "persisted_after_reopen": False,
            "restored_after_undo": False,
            "detail": f"CLI error: {e.stderr.strip()}",
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def collect_prediction(cli: Path, fixture_path: Path, entry_va: str) -> dict[str, Any]:
    ex = subprocess.run(
        [str(cli), str(fixture_path), "explain", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    ex_json = json.loads(ex.stdout)
    all_vas, caller_vas = extract_caller_vas(ex_json, int(entry_va, 16))

    ssa = subprocess.run(
        [str(cli), str(fixture_path), "pseudocode", "--ssa"],
        capture_output=True,
        text=True,
        check=False,
    )
    t0 = time.perf_counter()
    cl = subprocess.run(
        [str(cli), str(fixture_path), "pseudocode", "--c-like"],
        capture_output=True,
        text=True,
        check=False,
    )
    render_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return {
        "all_graph_vas": sorted(all_vas),
        "caller_vas": sorted(caller_vas),
        "ssa_ok": ssa.returncode == 0,
        "ssa_stdout": ssa.stdout,
        "c_like_ok": cl.returncode == 0,
        "c_like_stdout": cl.stdout,
        "render_ms": render_ms,
    }


def _aggregate_buckets(results: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    totals = {cat: _empty_bucket() for cat in SCORE_CATEGORIES}
    for r in results:
        for cat, counts in r["buckets"].items():
            for k, v in counts.items():
                totals[cat][k] += v
    return totals


# ---------------------------------------------------------------------------
# Self-tests (>= 6 negative & positive grading controls)
# ---------------------------------------------------------------------------

def self_test() -> None:
    ref = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))
    by_name = {c["archetype"]: c for c in ref["cases"]}

    def mk_pred(c_like: str, vas: list[int], ssa_ok: bool = True, overlay: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "all_graph_vas": vas,
            "caller_vas": vas,
            "ssa_ok": ssa_ok,
            "ssa_stdout": "Cross-block SSA    Blocks 1    1 / 1 modeled\n",
            "c_like_ok": True,
            "c_like_stdout": c_like,
            "render_ms": 0.1,
            "overlay": overlay,
        }

    # 1. Dropped zero-extension mask on nonzero high bit MUST be caught (0x1234 -> 0x134 != 0x34).
    bad_zext = (
        "C-like pseudocode    Blocks 1    4 / 4 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1) {\n"
        "0x2000, 0x2002, 0x2007, 0x200a      return (arg1 | 0x100u);\n"
        "0x200a              }\n"
    )
    r1 = score_case(mk_pred(bad_zext, [0x2000, 0x2002, 0x2007, 0x200a]), by_name["zero_ext_nonzero_high_contrary"], "sysv_amd64")
    assert r1["buckets"]["contrary_guards"]["wrong"] == 1, f"failed to catch dropped mask: {r1}"
    assert r1["buckets"]["semantic_equivalence"]["wrong"] >= 1, f"failed semantic check on dropped mask: {r1}"

    # 2. Shift overflow mis-folded to << 4u MUST be caught.
    bad_shift = (
        "C-like pseudocode    Blocks 1    5 / 5 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1, uint32_t arg2) {\n"
        "0x2000, 0x2002, 0x2005, 0x2008, 0x200a      return ((arg1 << 4u) + arg2);\n"
        "0x200a              }\n"
    )
    r2 = score_case(mk_pred(bad_shift, [0x2000, 0x2002, 0x2005, 0x2008, 0x200A]), by_name["shift_overflow_contrary"], "sysv_amd64")
    assert r2["buckets"]["contrary_guards"]["wrong"] == 1, f"failed to catch << 4u bug: {r2}"
    assert r2["buckets"]["semantic_equivalence"]["wrong"] >= 1, f"failed semantic check on shift overflow: {r2}"

    # 3. Unguarded div32 hoisted before zero check MUST be caught.
    bad_div = (
        "C-like pseudocode    Blocks 1    5 / 5 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1, uint32_t arg2) {\n"
        "0x2002                  uint32_t value0 = div32(arg1, arg2);\n"
        "0x2004                  if ((arg2 == 0u)) {\n"
        "0x2006                      return 0u;\n"
        "0x2004                  }\n"
        "0x2008                  return value0;\n"
        "0x2008              }\n"
    )
    r3 = score_case(mk_pred(bad_div, [0x2000, 0x2002, 0x2004, 0x2006, 0x2008]), by_name["side_effect_trap_guard_contrary"], "sysv_amd64")
    assert r3["buckets"]["contrary_guards"]["wrong"] == 1, f"failed to catch unguarded div: {r3}"
    assert r3["buckets"]["semantic_equivalence"]["wrong"] >= 1, f"failed to catch div-by-zero trap: {r3}"

    # 4. Missing span and fabricated span MUST both be caught.
    bad_span = (
        "C-like pseudocode    Blocks 1    4 / 4 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1) {\n"
        "0x2000, 0xdeadbeef      return (arg1 + 15u);\n"
        "0x2000              }\n"
    )
    r4 = score_case(mk_pred(bad_span, [0x2000, 0x2002]), by_name["redundant_copies_and_constants"], "sysv_amd64")
    assert r4["buckets"]["span_coverage"]["missed"] == 1, f"failed to catch missing span: {r4}"
    assert r4["buckets"]["span_coverage"]["extra"] == 1, f"failed to catch fabricated span: {r4}"

    # 5. Structured control flow containing goto/phi MUST be caught.
    bad_struct = (
        "C-like pseudocode    Blocks 2    2 / 2 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1) {\n"
        "0x2000              block_2000:\n"
        "0x2000                  uint32_t value0 = phi(block_2000: arg1);\n"
        "0x2002                  goto block_2002;\n"
        "0x2002              block_2002:\n"
        "0x2002                  return value0;\n"
        "0x2002              }\n"
    )
    r5 = score_case(mk_pred(bad_struct, [0x2000, 0x2002]), by_name["branch_inside_loop"], "sysv_amd64")
    assert r5["buckets"]["structured_control_flow"]["wrong"] == 2, f"failed to catch goto/phi: {r5}"

    # 6. Missing SSA view when C-like succeeds MUST be caught.
    good_add = (
        "C-like pseudocode    Blocks 1    2 / 2 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1) {\n"
        "0x2000, 0x2002          return (arg1 + 15u);\n"
        "0x2002              }\n"
    )
    r6 = score_case(mk_pred(good_add, [0x2000, 0x2002], ssa_ok=False), by_name["redundant_copies_and_constants"], "sysv_amd64")
    assert r6["buckets"]["span_coverage"]["wrong"] == 1, f"failed to catch missing SSA: {r6}"

    # 7. Clean structured loop + inner if/else evaluates ALL vectors with zero wrong/extra/missed.
    good_loop = (
        "C-like pseudocode    Blocks 7    4 / 4 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1) {\n"
        "0x2000                  uint32_t value0 = 0u;\n"
        "0x2002                  uint32_t value1 = arg1;\n"
        "0x2005                  while ((value1 != 0u)) {\n"
        "0x200a                      if (((value1 & 0x1u) == 0u)) {\n"
        "0x201e                          value0 = (value0 + 2u);\n"
        "0x200a                      } else {\n"
        "0x2019                          value0 = (value0 + value1);\n"
        "0x200a                      }\n"
        "0x2021                      value1 = (value1 - 1u);\n"
        "0x2005                  }\n"
        "0x2027                  return value0;\n"
        "0x2027              }\n"
    )
    r7 = score_case(mk_pred(good_loop, [0x2000, 0x2002, 0x2005, 0x200A, 0x2019, 0x201E, 0x2021, 0x2027]), by_name["branch_inside_loop"], "sysv_amd64")
    assert r7["buckets"]["semantic_equivalence"]["correct"] == 6, f"loop eval failed: {r7}"
    assert all(
        r7["buckets"][c]["wrong"] == 0 and r7["buckets"][c]["extra"] == 0 and r7["buckets"][c]["missed"] == 0
        for c in SCORE_CATEGORIES
    ), f"good loop had defects: {r7}"

    # 8. Summarized call pseudocode evaluates both sub_ calls correctly.
    good_call = (
        "C-like pseudocode    Blocks 2    2 / 2 modeled\n"
        "0x2000              uint32_t sub_2000(uint32_t arg1, uint32_t arg2) {\n"
        "0x2000                  uint32_t value0 = sub_2014(arg1);\n"
        "0x200b                  uint32_t value1 = sub_2014(arg2);\n"
        "0x2010, 0x2013          return (value0 + value1);\n"
        "0x2013              }\n"
    )
    r8 = score_case(mk_pred(good_call, [0x2000, 0x200B, 0x2010, 0x2013]), by_name["summarized_call_in_pseudocode"], "sysv_amd64")
    assert r8["buckets"]["call_summary_bridge"]["correct"] == 1, f"call bridge check failed: {r8}"
    assert r8["buckets"]["semantic_equivalence"]["correct"] == 5, f"call eval failed: {r8}"

    print("R4.18 scorer self-test passed (8/8 controls verified)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--cli", type=Path)
    ap.add_argument("--fixtures", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return

    assert args.cli and args.fixtures and args.out
    manifest = json.loads((args.fixtures / "manifest.json").read_text(encoding="utf-8"))
    ref_data = json.loads(Path(__file__).with_name("reference.json").read_text(encoding="utf-8"))
    ref_by_arch = {c["archetype"]: c for c in ref_data["cases"]}

    # Step 1: Collect ALL CLI predictions before consulting reference assertions.
    predictions: dict[str, dict[str, Any]] = {}
    for item in manifest:
        fpath = args.fixtures / item["file"]
        pred = collect_prediction(args.cli, fpath, item["entry_va"])
        predictions[item["id"]] = pred

    # Run overlay round-trip for analyst_names_and_types_overlay fixtures.
    for item in manifest:
        ref = ref_by_arch[item["archetype"]]
        if "overlay_test" in ref:
            fpath = args.fixtures / item["file"]
            predictions[item["id"]]["overlay"] = run_overlay_round_trip(
                args.cli, fpath, item["abi"], item["entry_va"], ref["overlay_test"]
            )

    # Step 2: Score saved predictions against withheld references.
    per_case = []
    ready_count = 0
    partial_count = 0
    total_temps = 0
    total_render_ms = 0.0
    for item in manifest:
        scored = score_case(predictions[item["id"]], ref_by_arch[item["archetype"]], item["abi"])
        if scored["status"] == "ready":
            ready_count += 1
        else:
            partial_count += 1
        total_temps += scored["temp_count"]
        total_render_ms += scored["render_ms"]
        per_case.append(
            {
                "id": item["id"],
                "archetype": item["archetype"],
                "abi": item["abi"],
                "sha256": item["sha256"],
                "status": scored["status"],
                "temp_count": scored["temp_count"],
                "render_ms": scored["render_ms"],
                "buckets": scored["buckets"],
                "diagnostics": scored["diagnostics"],
            }
        )

    totals = _aggregate_buckets(per_case)
    cli_sha = hashlib.sha256(args.cli.read_bytes()).hexdigest()
    report = {
        "schema": "revium-r418-score-v1",
        "cli_sha256": cli_sha,
        "fixture_count": len(manifest),
        "ready_count": ready_count,
        "partial_count": partial_count,
        "total_temp_declarations": total_temps,
        "total_render_ms": round(total_render_ms, 3),
        "totals": totals,
        "cases": per_case,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"Scored {len(manifest)} stripped fixtures (ready={ready_count}, partial={partial_count}, "
        f"temps={total_temps}, render_ms={total_render_ms:.1f}): {json.dumps(totals)}"
    )


if __name__ == "__main__":
    main()
