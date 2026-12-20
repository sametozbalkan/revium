#!/usr/bin/env python3
"""Independent checker for printed studio_palette C-like table reads (R4.12)."""

import hashlib
import json
import re
import shutil
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
R49 = Path(__file__).resolve().parents[1] / "r49"
sys.path.insert(0, str(R49))
import check_c  # noqa: E402
import oracle  # noqa: E402
import run as r49  # noqa: E402
import vectors  # noqa: E402

Unscored, PF_W, PF_R, PT_DYNAMIC, DYN = check_c.Unscored, 2, 4, 2, struct.Struct("<QQ")
SAFE_DYN = frozenset({0, 4, 5, 6, 10, 11, 30, 0x6FFFFEF5, 0x6FFFFFFB})
HEADER = re.compile(r"C-like pseudocode    Blocks ([0-9]{1,4})    ([0-9]+) / ([0-9]+) modeled")
ADDR_DECL = re.compile(r"uintptr_t (address[0-9]{1,6}) = (?:\(uintptr_t\))?(0x[0-9a-f]{1,16})(?:ull)?;")
WORD_DECL = re.compile(r"uint32_t ((?:value|saved)[0-9]{1,6}) = (.+);")
READ_CALL, READ_BASE = re.compile(r"\bread_le32\("), re.compile(r"(address[0-9]{1,6}) \+ (\(.+\))")


class Partial(ValueError):
    pass


def static_elf_ok(data):
    phoff, _, _, _, phentsize, phnum = r49.ELF_HEADER.unpack_from(data)[5:11]
    dyns = [
        (o, f)
        for i in range(phnum)
        for k, _, o, _, _, f, _, _ in (r49.PROGRAM_HEADER.unpack_from(data, phoff + i * phentsize),)
        if k == PT_DYNAMIC
    ]
    if not dyns:
        return True
    off, fsz = dyns[0]
    if len(dyns) > 1 or not (0 < fsz <= 4096) or fsz % 16 or off + fsz > len(data):
        return False
    entries = [DYN.unpack_from(data, off + p) for p in range(0, fsz, 16)]
    return entries[-1][0] == 0 and all(t in SAFE_DYN and not (t == 30 and (v & 4)) for t, v in entries)


def read_table(data, segments, address):
    end = address + 64
    hits = (
        [s for s in segments if s[2] < end and address < s[2] + s[4]]
        if 0 <= address and end <= r49.ADDRESS_LIMIT
        else []
    )
    if len(hits) != 1:
        raise Unscored("table read address out of bounds or ambiguous")
    flags, offset, va, filesz, _ = hits[0]
    start, file_end = offset + address - va, offset + address - va + 64
    if (
        (flags & (PF_R | PF_W | r49.PF_X)) != PF_R
        or va > address
        or end > va + filesz
        or start < 0
        or file_end > len(data)
    ):
        raise Unscored("table read not backed by read-only non-executable file bytes")
    if any(s is not hits[0] and s[3] and s[1] < file_end and start < s[1] + s[3] for s in segments):
        raise Unscored("table read hits aliased file bytes")
    return struct.unpack_from("<16I", data, start)


def match_paren(text, start):
    depth = 0
    for i in range(start, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i
    raise Unscored("unclosed parenthesis")


def parse_word(text, word_types, addrs):
    # Reuse check_c's safe parser for word expressions and scaled indices.
    if len(text) > check_c.EXPR_LIMIT or re.search(r"\btr[0-9]+\b", text):
        raise Unscored("expression exceeds limit or uses reserved name")
    rewritten, reads, local_types = text, [], dict(word_types)
    while (call := READ_CALL.search(rewritten)) is not None:
        if len(reads) >= 8:
            raise Unscored("too many table reads in expression")
        close = match_paren(rewritten, call.end() - 1)
        m = READ_BASE.fullmatch(rewritten[call.end() : close])
        if m is None or m[1] not in addrs or match_paren(m[2], 0) != len(m[2]) - 1:
            raise Unscored(f"unsupported read_le32 form: {rewritten[call.start() : close + 1]!r}")
        mul = check_c.parse_expression(m[2][1:-1], word_types)
        if mul[0] != "word" or mul[1] != "*" or mul[2][1] != ("word", "literal", 4):
            raise Unscored("read_le32 requires (word_expression * 4u)")
        slot = f"tr{len(reads)}"
        reads.append((slot, addrs[m[1]], mul[2][0]))
        local_types[slot], rewritten = "word", rewritten[: call.start()] + slot + rewritten[close + 1 :]
    tree = check_c.parse_expression(rewritten, local_types)
    if tree[0] != "word":
        raise Unscored("expression outside unsigned word subset")
    return tree, tuple(reads)


def parse_program(data, address, known_sites, blocks):
    if len(data) > check_c.TEXT_LIMIT:
        raise Unscored("C-like output exceeds size limit")
    lines = data.decode("ascii").splitlines()
    if lines and lines[0].startswith("Partial analysis"):
        raise Partial(lines[0].split("    ", 1)[-1].strip())
    hdr = HEADER.fullmatch(lines[0]) if lines else None
    if hdr is None or tuple(map(int, hdr.groups())) != (blocks, len(known_sites), len(known_sites)):
        raise ValueError("C-like header disagrees with control flow or complete modeling")
    rows, seen = [], set()
    for line in lines[1:]:
        if (row := check_c.ROW.fullmatch(line)) is None:
            if rows or line.lstrip().startswith("0x"):
                raise ValueError(f"unexpected line: {line!r}")
            continue
        sites = [int(raw, 16) for raw in row[1].split(", ")]
        if any(s not in known_sites for s in sites):
            raise ValueError(f"unknown source site: {row[1]}")
        seen.update(sites)
        rows.append(row[2])
    sig = check_c.SIGNATURE.fullmatch(rows[0]) if rows and rows[-1] == "}" and seen == known_sites else None
    if sig is None or int(sig[2], 16) != address:
        raise ValueError("bad source links or entry signature")
    if sig[1] != "uint32_t" or blocks != 1 or not 3 <= len(rows) <= check_c.STATEMENT_LIMIT + 3:
        raise Unscored("unsupported return type, control flow, or statement count")
    raw_args = sig[3].split(", ") if sig[3] else []
    args = [m[1] for d in raw_args if (m := check_c.ARGUMENT.fullmatch(d))]
    if len(args) != len(raw_args) or len(set(args)) != len(args):
        raise Unscored(f"unsupported arguments: {sig[3]!r}")
    if (ret := check_c.RETURN.fullmatch(rows[-2])) is None:
        raise Unscored("missing final return statement")
    word_types, addrs, decls, total_reads = dict.fromkeys(args, "word"), {}, [], 0
    for stmt in rows[1:-2]:
        if stmt in ("// entry marker", "// alignment"):
            continue
        if (m := ADDR_DECL.fullmatch(stmt)) is not None:
            if m[1] in addrs or m[1] in word_types or int(m[2], 16) >= r49.ADDRESS_LIMIT:
                raise Unscored(f"bad addr {m[1]!r}")
            addrs[m[1]] = int(m[2], 16)
        elif (m := WORD_DECL.fullmatch(stmt)) is not None and m[1] not in word_types and m[1] not in addrs:
            expr = parse_word(m[2], word_types, addrs)
            total_reads += len(expr[1])
            decls.append((m[1], expr))
            word_types[m[1]] = "word"
        else:
            raise Unscored(f"unsupported or repeated statement: {stmt!r}")
    ret_expr = parse_word(ret[1], word_types, addrs)
    if (total_reads := total_reads + len(ret_expr[1])) == 0:
        raise Unscored("no indexed table read found")
    return args, decls, ret_expr, total_reads


def check_output(c_like, address, sites, blocks, call, image, segments, expected, vecs):
    tables = {}

    def eval_word(expr, env):
        tree, reads = expr
        if not reads:
            return check_c.value(tree, env)
        local = dict(env)
        for slot, base, idx_tree in reads:
            if not 0 <= (idx := check_c.value(idx_tree, env)) < 16:
                raise Unscored("index outside table")
            if base not in tables:
                tables[base] = read_table(image, segments, base)
            local[slot] = tables[base][idx]
        return check_c.value(tree, local)

    try:
        if call is not None:
            raise Unscored("interprocedural control flow")
        args, decls, ret_expr, read_count = parse_program(c_like, address, sites, blocks)
        if not static_elf_ok(image):
            raise Unscored("ELF dynamic table disallows static reads")
        for a, b in vecs:
            env = {name: {"arg1": a, "arg2": b}[name] for name in args}
            for name, expr in decls:
                env[name] = eval_word(expr, env)
            actual, ref = eval_word(ret_expr, env), expected(a, b)
            if type(ref) is not int or not 0 <= ref <= check_c.WORD_MAX:
                raise ValueError("oracle outside word")
            if actual != ref:
                return {"status": "incorrect", "inputs": [a, b], "actual": actual, "expected": ref}
        return {"status": "correct", "vectors": len(vecs), "reads": read_count}
    except Partial as err:
        return {"status": "unsupported", "reason": str(err)}
    except Unscored as err:
        return {"status": "unscored", "reason": str(err)}


def check_corpus(cli, folder):
    report = check_c.read_report(folder / "report.json")
    if r49.digest(Path(cli)) != report["revium_sha256"]:
        raise ValueError("CLI digest mismatch")
    if (
        report["corpus"] != "r49"
        or report["vectors"] != len(vectors.VECTORS)
        or any(
            r49.digest(R49 / n) != report["source_sha256"].get(n)
            for n in ("studio.cpp", "oracle.py", "vectors.py")
        )
    ):
        raise ValueError("corpus report disagrees with frozen R4.9 sources or vectors")
    builds = {b["optimization"]: b for b in report["builds"] if b["family"] == "C++"}
    if set(builds) != set(r49.LEVELS):
        raise ValueError("missing C++ O1/O2 builds in corpus report")
    rows = []
    for level in r49.LEVELS:
        build = builds[level]
        matches = [r for r in build["rows"] if r["symbol"] == "studio_palette"]
        if len(matches) != 1:
            raise ValueError(f"expected one studio_palette row in C++ O{level}")
        row, artifact = matches[0], folder / f"C++-O{level}" / "fixture.so"
        addr, size, image = row["address"], row["size"], artifact.read_bytes()
        segs = r49.load_segments(image)
        if (
            hashlib.sha256(image).hexdigest() != build["sha256"]
            or hashlib.sha256(r49.function_bytes(image, segs, addr, size)).hexdigest()
            != row["function_sha256"]
            or (
                shutil.which("nm")
                and r49.symbols(artifact, {"studio_palette"})["studio_palette"] != (addr, size)
            )
        ):
            raise ValueError(f"fixture or symbol digest mismatch in C++ O{level}")
        expl = json.loads(r49.run([cli, str(artifact), "explain", "--start", hex(addr), "--json"]))
        c_like = r49.run([cli, str(artifact), "pseudocode", "--start", hex(addr), "--c-like"])
        if expl["graph"]["root"] != addr:
            raise ValueError(f"explain root mismatch in C++ O{level}")
        if "Partial" in expl["flow"]:
            if not c_like.startswith(b"Partial analysis"):
                raise ValueError(f"partial mismatch in C++ O{level}")
            res = {"status": "unsupported", "reason": expl["flow"]["Partial"]}
        else:
            flow = expl["flow"]["Ready"]
            res = check_output(
                c_like,
                addr,
                {int(s) for s in expl["graph"]["lines"]},
                len(flow["nodes"]),
                flow.get("call"),
                image,
                segs,
                oracle.studio_palette,
                vectors.VECTORS,
            )
        rows.append({"optimization": level, "symbol": "studio_palette", "address": addr, **res})
        print(f"C++  O{level} studio_palette {res}", flush=True)
    return rows


def make_elf(table, *, flags=PF_R, filesz=None, extra=(), dyn=None):
    phnum, body = 1 + len(extra) + int(dyn is not None), bytearray(table)
    off = r49.ELF_HEADER.size + phnum * r49.PROGRAM_HEADER.size
    phdrs = [
        r49.PROGRAM_HEADER.pack(
            r49.PT_LOAD, flags, off, 0x2000, 0, len(table) if filesz is None else filesz, len(table), 1
        ),
        *(
            r49.PROGRAM_HEADER.pack(r49.PT_LOAD, f, off if o is None else o, v, 0, fs, ms, 1)
            for f, o, v, fs, ms in extra
        ),
    ]
    if dyn is not None:
        db = b"".join(DYN.pack(t, v) for t, v in dyn)
        body.extend(db)
        phdrs.append(
            r49.PROGRAM_HEADER.pack(PT_DYNAMIC, PF_R, off + len(table), 0x4000, 0, len(db), len(db), 1)
        )
    hdr = r49.ELF_HEADER.pack(
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,
        62,
        1,
        0,
        r49.ELF_HEADER.size,
        0,
        0,
        r49.ELF_HEADER.size,
        r49.PROGRAM_HEADER.size,
        phnum,
        0,
        0,
        0,
    )
    return hdr + b"".join(phdrs) + bytes(body)


def self_test():
    if not __debug__:
        raise SystemExit("self-test requires normal Python assertion mode")

    def render(*s):
        return "\n".join(
            [
                "C-like pseudocode    Blocks 1    2 / 2 modeled",
                "0x1000              uint32_t sub_1000(uint32_t arg1, uint32_t arg2) {",
                *(f"0x1000, 0x1003      {x}" for x in s),
                "0x1003              }",
            ]
        ).encode("ascii")

    table, sites = struct.pack("<16I", *oracle._STUDIO_PALETTE), {0x1000, 0x1003}
    good = make_elf(table, dyn=[(6, 0x100), (0, 0)])
    segs = r49.load_segments(good)

    def run_case(src, img=good, vecs=vectors.VECTORS):
        return check_output(
            src,
            0x1000,
            sites,
            1,
            None,
            img,
            segs if img is good else r49.load_segments(img),
            oracle.studio_palette,
            vecs,
        )

    ok1 = render(
        "// entry marker",
        "uintptr_t address1 = (uintptr_t)0x2000ull;",
        "uint32_t value6 = read_le32(address1 + ((arg1 & 0xfu) * 4u));",
        "uint32_t value7 = (value6 + read_le32(address1 + (((arg1 ^ arg2) & 0xfu) * 4u)));",
        "return (value7 ^ (arg2 >> 4u));",
    )
    ok2 = render(
        "uintptr_t address2 = 0x2000;",
        "uint32_t value4 = ((arg1 ^ arg2) & 0xfu);",
        "uint32_t value5 = read_le32(address2 + ((arg1 & 0xfu) * 4u));",
        "return ((value5 + read_le32(address2 + (value4 * 4u))) ^ (arg2 >> 4u));",
    )
    assert (
        run_case(ok1) == {"status": "correct", "vectors": len(vectors.VECTORS), "reads": 2}
        and run_case(ok2)["status"] == "correct"
    )
    assert run_case(ok1.replace(b"(arg2 >> 4u)", b"(arg2 >> 3u)"))["status"] == "incorrect"
    assert run_case(b"Partial analysis    opaque effect at 0x1071\n")["status"] == "unsupported"
    assert run_case(ok1.replace(b"(arg1 & 0xfu)", b"(arg1 & 0x1fu)"))["status"] == "unscored"
    assert run_case(ok1.replace(b"(arg1 & 0xfu)", b"arg1"), vecs=[(0x80000000, 0)])["status"] == "unscored"
    for bad in (
        "read_le32(address1 + ((arg1 & 0xfu) * 8u))",
        "read_le32(address1 + 0x4u)",
        "read_le32(0x2000ull)",
        "read_le32(arg1 + ((arg2 & 0xfu) * 4u))",
        "read_le32(address1 + (arg1 + arg2 * 4u))",
        "read_le32(address1 + (arg1) + ((arg2 & 0xfu) * 4u))",
        "read_le32(address1 + (read_le32(address1 + ((arg1 & 0xfu) * 4u)) * 4u))",
        "__import__(arg1)",
        "tr0",
    ):
        assert (
            run_case(render("uintptr_t address1 = (uintptr_t)0x2000ull;", f"return {bad};"))["status"]
            == "unscored"
        )
    for bad_elf in (
        make_elf(table, flags=PF_R | PF_W),
        make_elf(table, flags=PF_R | r49.PF_X),
        make_elf(table, filesz=60),
        make_elf(table, extra=[(PF_R, None, 0x2000, 64, 64)]),
        make_elf(table, extra=[(PF_R, None, 0x3000, 64, 64)]),
        make_elf(table, dyn=[(7, 0x100), (0, 0)]),
    ):
        assert run_case(ok1, img=bad_elf)["status"] == "unscored"
    for bad_args in (
        (ok1, 0x1001, sites),
        (ok1, 0x1000, {0x1000, 0x1002}),
        (ok1, 0x1000, {0x1000, 0x1003, 0x1005}),
        (ok1.replace(b"2 / 2", b"1 / 2"), 0x1000, sites),
    ):
        try:
            parse_program(*bad_args, 1)
            raise AssertionError(bad_args[1:])
        except ValueError:
            pass
    print("self-test passed", flush=True)


if __name__ == "__main__":
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        sys.exit(self_test() or 0)
    if len(argv) != 2 or any(a.startswith("-") for a in argv):
        raise SystemExit("usage: check_tables.py CLI target/r49/LABEL-r49 | --self-test")
    rows = check_corpus(str(Path(argv[0]).resolve(strict=True)), Path(argv[1]).resolve(strict=True))
    sys.exit(int(any(r["status"] != "correct" for r in rows)))
