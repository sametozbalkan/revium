#!/usr/bin/env python3
"""Independent checker for printed rust_grid_choice C-like byte table reads (R4.13)."""

import hashlib
import json
import re
import shutil
import struct
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
R49 = Path(__file__).resolve().parents[1] / "r49"
sys.path.insert(0, str(R49))
import check_c  # noqa: E402
import run as r49  # noqa: E402

Unscored = check_c.Unscored
PF_W, PF_R, PT_DYNAMIC = 2, 4, 2
DYN = struct.Struct("<QQ")
SAFE_DYN = frozenset({0, 4, 5, 6, 10, 11, 30, 0x6FFFFEF5, 0x6FFFFFFB})
TABLE_LEN = 4
HEADER = re.compile(r"C-like pseudocode    Blocks ([0-9]{1,4})    ([0-9]+) / ([0-9]+) modeled")
ADDR_DECL = re.compile(
    r"uintptr_t (address[0-9]{1,6}) = (?:\(uintptr_t\))?(0x[0-9a-f]{1,16})(?:ull)?;"
)
WORD_DECL = re.compile(r"uint32_t ((?:value|saved)[0-9]{1,6}) = (.+);")
READ_CALL = re.compile(r"\bread_byte\(")
READ_BASE = re.compile(r"(address[0-9]{1,6}) \+ (.+)")
IDENT = re.compile(r"[a-z][a-z0-9_]*")
R48_SOURCES = ("grid.rs", "oracle.py", "README.md", "run.py")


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
    return entries[-1][0] == 0 and all(
        t in SAFE_DYN and not (t == 30 and (v & 4)) for t, v in entries
    )


def read_byte_table(data, segments, address):
    end = address + TABLE_LEN
    hits = (
        [s for s in segments if s[2] < end and address < s[2] + s[4]]
        if 0 <= address and end <= r49.ADDRESS_LIMIT
        else []
    )
    if len(hits) != 1:
        raise Unscored("byte table read address out of bounds or ambiguous")
    flags, offset, va, filesz, _ = hits[0]
    start, file_end = offset + address - va, offset + address - va + TABLE_LEN
    if (
        (flags & (PF_R | PF_W | r49.PF_X)) != PF_R
        or va > address
        or end > va + filesz
        or start < 0
        or file_end > len(data)
    ):
        raise Unscored("byte table read not backed by read-only non-executable file bytes")
    if any(
        s is not hits[0] and s[3] and s[1] < file_end and start < s[1] + s[3]
        for s in segments
    ):
        raise Unscored("byte table read hits aliased file bytes")
    return tuple(data[start:file_end])


def match_paren(text, start):
    depth = 0
    for i in range(start, len(text)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return i
    raise Unscored("unclosed parenthesis")


def parse_word(text, word_types, addrs):
    # Reuse check_c's safe parser for word expressions and bounded byte indices.
    if len(text) > check_c.EXPR_LIMIT or re.search(r"\btr[0-9]+\b", text):
        raise Unscored("expression exceeds limit or uses reserved name")
    rewritten, reads, local_types = text, [], dict(word_types)
    while (call := READ_CALL.search(rewritten)) is not None:
        if len(reads) >= 8:
            raise Unscored("too many byte table reads in expression")
        close = match_paren(rewritten, call.end() - 1)
        m = READ_BASE.fullmatch(rewritten[call.end() : close])
        if m is None or m[1] not in addrs:
            raise Unscored(f"unsupported read_byte form: {rewritten[call.start() : close + 1]!r}")
        raw_index = m[2]
        is_group = raw_index.startswith("(") and match_paren(raw_index, 0) == len(raw_index) - 1
        is_name = IDENT.fullmatch(raw_index) is not None and raw_index in word_types
        if not (is_group or is_name):
            raise Unscored(
                f"unsupported read_byte index form: {rewritten[call.start() : close + 1]!r}"
            )
        idx_tree = check_c.parse_expression(raw_index[1:-1] if is_group else raw_index, word_types)
        if idx_tree[0] != "word":
            raise Unscored("read_byte index must be an unsigned word")
        slot = f"tr{len(reads)}"
        reads.append((slot, addrs[m[1]], idx_tree))
        local_types[slot] = "word"
        rewritten = rewritten[: call.start()] + slot + rewritten[close + 1 :]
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
    rows, seen, first_sites = [], set(), None
    for line in lines[1:]:
        if (row := check_c.ROW.fullmatch(line)) is None:
            if rows or line.lstrip().startswith("0x"):
                raise ValueError(f"unexpected line: {line!r}")
            continue
        sites = [int(raw, 16) for raw in row[1].split(", ")]
        if any(s not in known_sites for s in sites):
            raise ValueError(f"unknown source site: {row[1]}")
        if first_sites is None:
            first_sites = sites
        seen.update(sites)
        rows.append(row[2])
    sig = (
        check_c.SIGNATURE.fullmatch(rows[0])
        if rows and rows[-1] == "}" and seen == known_sites and first_sites == [address]
        else None
    )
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
        elif (
            (m := WORD_DECL.fullmatch(stmt)) is not None
            and m[1] not in word_types
            and m[1] not in addrs
        ):
            expr = parse_word(m[2], word_types, addrs)
            total_reads += len(expr[1])
            decls.append((m[1], expr))
            word_types[m[1]] = "word"
        else:
            raise Unscored(f"unsupported or repeated statement: {stmt!r}")
    ret_expr = parse_word(ret[1], word_types, addrs)
    if (total_reads := total_reads + len(ret_expr[1])) == 0:
        raise Unscored("no indexed byte table read found")
    return args, decls, ret_expr, total_reads


def check_output(c_like, address, sites, blocks, call, image, segments, expected, vecs):
    if not vecs:
        raise ValueError("expected non-empty oracle vectors")
    tables = {}

    def eval_word(expr, env):
        tree, reads = expr
        if not reads:
            return check_c.value(tree, env)
        local = dict(env)
        for slot, base, idx_tree in reads:
            idx = check_c.value(idx_tree, env)
            if type(idx) is not int or not 0 <= idx < TABLE_LEN:
                raise Unscored("index outside byte table")
            if base not in tables:
                tables[base] = read_byte_table(image, segments, base)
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


def load_r48_grid():
    cases, vecs = r49.load_corpus("r48")
    return dict(cases["Rust"])["rust_grid_choice"], vecs


def check_corpus(cli, folder):
    report = check_c.read_report(folder / "report.json")
    if r49.digest(Path(cli)) != report["revium_sha256"]:
        raise ValueError("CLI digest mismatch")
    expected, vecs = load_r48_grid()
    if (
        report["corpus"] != "r48"
        or report["vectors"] != len(vecs)
        or any(
            r49.digest(r49.R48 / name) != report["source_sha256"].get(name)
            for name in R48_SOURCES
        )
    ):
        raise ValueError("corpus report disagrees with frozen R4.8 sources or vectors")
    rust_builds = [b for b in report["builds"] if b["family"] == "Rust"]
    builds = {b["optimization"]: b for b in rust_builds}
    if len(rust_builds) != len(r49.LEVELS) or set(builds) != set(r49.LEVELS):
        raise ValueError("missing or duplicate Rust O1/O2 builds in corpus report")
    rows = []
    for level in r49.LEVELS:
        build = builds[level]
        matches = [r for r in build["rows"] if r["symbol"] == "rust_grid_choice"]
        if len(matches) != 1:
            raise ValueError(f"expected one rust_grid_choice row in Rust O{level}")
        row, artifact = matches[0], folder / f"Rust-O{level}" / "fixture.so"
        addr, size, image = row["address"], row["size"], artifact.read_bytes()
        segs = r49.load_segments(image)
        if (
            hashlib.sha256(image).hexdigest() != build["sha256"]
            or hashlib.sha256(r49.function_bytes(image, segs, addr, size)).hexdigest()
            != row["function_sha256"]
            or (
                shutil.which("nm")
                and r49.symbols(artifact, {"rust_grid_choice"})["rust_grid_choice"] != (addr, size)
            )
        ):
            raise ValueError(f"fixture or symbol digest mismatch in Rust O{level}")
        expl = json.loads(r49.run([cli, str(artifact), "explain", "--start", hex(addr), "--json"]))
        c_like = r49.run([cli, str(artifact), "pseudocode", "--start", hex(addr), "--c-like"])
        if expl["graph"]["root"] != addr:
            raise ValueError(f"explain root mismatch in Rust O{level}")
        if "Partial" in expl["flow"]:
            if not c_like.startswith(b"Partial analysis"):
                raise ValueError(f"partial mismatch in Rust O{level}")
            res = {"status": "unsupported", "reason": expl["flow"]["Partial"]}
        elif "Ready" in expl["flow"]:
            flow = expl["flow"]["Ready"]
            res = check_output(
                c_like,
                addr,
                {int(s) for s in expl["graph"]["lines"]},
                len(flow["nodes"]),
                flow.get("call"),
                image,
                segs,
                expected,
                vecs,
            )
        else:
            raise ValueError(f"unexpected explain flow in Rust O{level}")
        rows.append({"optimization": level, "symbol": "rust_grid_choice", "address": addr, **res})
        print(f"Rust O{level} rust_grid_choice {res}", flush=True)
    return rows


def make_elf(table, *, va=0x34C, flags=PF_R, filesz=None, extra=(), dyn=None):
    phnum, body = 1 + len(extra) + int(dyn is not None), bytearray(table)
    off = r49.ELF_HEADER.size + phnum * r49.PROGRAM_HEADER.size
    phdrs = [
        r49.PROGRAM_HEADER.pack(
            r49.PT_LOAD,
            flags,
            off,
            va,
            0,
            len(table) if filesz is None else filesz,
            len(table),
            1,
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
            r49.PROGRAM_HEADER.pack(
                PT_DYNAMIC, PF_R, off + len(table), 0x4000, 0, len(db), len(db), 1
            )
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


def expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def self_test():
    if not __debug__:
        raise SystemExit("self-test requires normal Python assertion mode")

    expected, vecs = load_r48_grid()
    sites = {0x1400, 0x1402, 0x1405, 0x140C, 0x1410}
    table = bytes((13, 53, 37, 89))
    good = make_elf(table, dyn=[(30, 8), (0x6FFFFFFB, 1), (6, 0x260), (0, 0)])
    segs = r49.load_segments(good)

    def render(*stmts, blocks=1, modeled=5, total=5, sig_site="0x1400"):
        return "\n".join(
            [
                f"C-like pseudocode    Blocks {blocks}    {modeled} / {total} modeled",
                "Signature hint    fn(#1 word32, #2 word32) -> eax word32",
                "Possible integer inputs under System V AMD64 (ABI assumption)",
                "  #1  rdi    first use or merge edge  0x1400",
                "  #2  rsi    first use or merge edge  0x1400",
                f"{sig_site}              uint32_t sub_1400(uint32_t arg1, uint32_t arg2) {{",
                *(f"0x1400, 0x1402, 0x1405, 0x140c, 0x1410      {stmt}" for stmt in stmts),
                "0x1410              }",
            ]
        ).encode("ascii")

    def run_case(src, *, img=good, blocks=1, call=None, test_vecs=vecs):
        return check_output(
            src,
            0x1400,
            sites,
            blocks,
            call,
            img,
            segs if img is good else r49.load_segments(img),
            expected,
            test_vecs,
        )

    # Positive cases: exact printed R4.12 layout plus valid alternative spellings.
    exact = "\n".join(
        [
            "C-like pseudocode    Blocks 1    5 / 5 modeled",
            "Signature hint    fn(#1 word32, #2 word32) -> eax word32",
            "Possible integer inputs under System V AMD64 (ABI assumption)",
            "  #1  rdi    first use or merge edge  0x1400",
            "  #2  rsi    first use or merge edge  0x1400",
            "0x1400              uint32_t sub_1400(uint32_t arg1, uint32_t arg2) {",
            "0x1405                  uintptr_t address2 = (uintptr_t)0x34cull;",
            "0x1400, 0x1402, 0x140c      uint32_t value3 = read_byte(address2 + ((arg1 + arg2) & 0x3u));",
            "0x1410                  return value3;",
            "0x1410              }",
        ]
    ).encode("ascii")
    alt_named = render(
        "// entry marker",
        "uintptr_t address2 = 0x34c;",
        "uint32_t value1 = ((arg1 + arg2) & 0x3u);",
        "// alignment",
        "return read_byte(address2 + value1);",
    )
    alt_inline = render(
        "uintptr_t address2 = (uintptr_t)0x34cull;",
        "return read_byte(address2 + ((arg1 + arg2) & 0x3u));",
    )
    assert run_case(exact) == {"status": "correct", "vectors": len(vecs), "reads": 1}
    assert run_case(alt_named) == {"status": "correct", "vectors": len(vecs), "reads": 1}
    assert run_case(alt_inline) == {"status": "correct", "vectors": len(vecs), "reads": 1}

    # Semantic mismatches -> incorrect.
    assert run_case(exact.replace(b"(arg1 + arg2)", b"(arg1 ^ arg2)"))["status"] == "incorrect"
    wrong_table = make_elf(bytes((13, 53, 37, 90)))
    assert run_case(exact, img=wrong_table)["status"] == "incorrect"

    # Partial analysis -> unsupported.
    assert run_case(b"Partial analysis    opaque effect at 0x140c\n")["status"] == "unsupported"

    # Out-of-bounds indices -> unscored.
    assert run_case(exact.replace(b"& 0x3u", b"& 0x7u"))["status"] == "unscored"
    assert run_case(exact.replace(b"((arg1 + arg2) & 0x3u)", b"(arg1 + arg2)"))["status"] == "unscored"
    assert (
        run_case(
            render("uintptr_t address2 = (uintptr_t)0x34cull;", "return read_byte(address2 + arg1);"),
            test_vecs=[(0x80000000, 0)],
        )["status"]
        == "unscored"
    )

    # Unsupported syntax, precedence hazards, nested/wrong intrinsics, injection, missing reads.
    for bad in (
        "read_byte(address2 + ((arg1 + arg2) & 0x3u) * 4u)",
        "read_byte(address2 + (arg1) + (arg2))",
        "read_byte(address2 + arg1 + arg2)",
        "read_byte(address2 + arg1 & 0x3u)",
        "read_byte(address2 + 0x0u)",
        "read_byte(0x34cull)",
        "read_byte(arg1 + ((arg1 + arg2) & 0x3u))",
        "read_byte(address9 + ((arg1 + arg2) & 0x3u))",
        "read_byte(address2 + (read_byte(address2 + ((arg1 + arg2) & 0x3u))))",
        "read_byte(address2 + (arg1 == arg2))",
        "read_le32(address2 + (((arg1 + arg2) & 0x3u) * 4u))",
        "__import__(arg1)",
        "tr0",
        "13u",
    ):
        assert (
            run_case(render("uintptr_t address2 = (uintptr_t)0x34cull;", f"return {bad};"))["status"]
            == "unscored"
        )

    # Duplicate declarations, interprocedural calls, and unsupported block counts -> unscored.
    assert (
        run_case(
            render(
                "uintptr_t address2 = (uintptr_t)0x34cull;",
                "uintptr_t address2 = (uintptr_t)0x34cull;",
                "return read_byte(address2 + ((arg1 + arg2) & 0x3u));",
            )
        )["status"]
        == "unscored"
    )
    assert run_case(exact, call={"target": 0x1500})["status"] == "unscored"
    assert run_case(exact.replace(b"Blocks 1", b"Blocks 2"), blocks=2)["status"] == "unscored"

    # Bad ELF file backing, aliasing, out-of-bounds base, and unsafe dynamic tables -> unscored.
    assert run_case(exact.replace(b"0x34cull", b"0x9000ull"))["status"] == "unscored"
    for bad_elf in (
        make_elf(table, flags=PF_R | PF_W),
        make_elf(table, flags=PF_R | r49.PF_X),
        make_elf(table, filesz=3),
        make_elf(table, extra=[(PF_R, None, 0x34C, 4, 4)]),
        make_elf(table, extra=[(PF_R, None, 0x3000, 4, 4)]),
        make_elf(table, dyn=[(7, 0x100), (0, 0)]),
        make_elf(table, dyn=[(30, 4), (0, 0)]),
        make_elf(table, dyn=[(6, 0x100)]),
    ):
        assert run_case(exact, img=bad_elf)["status"] == "unscored"

    # Bad headers, entry signature, and source links -> ValueError.
    for bad_args in (
        (exact, 0x1401, sites, 1),
        (exact, 0x1400, {0x1400, 0x1402, 0x1405, 0x140C, 0x1411}, 1),
        (exact, 0x1400, sites | {0x1412}, 1),
        (exact.replace(b"5 / 5", b"4 / 5"), 0x1400, sites, 1),
        (
            render(
                "uintptr_t address2 = (uintptr_t)0x34cull;",
                "return read_byte(address2 + ((arg1 + arg2) & 0x3u));",
                sig_site="0x1405",
            ),
            0x1400,
            sites,
            1,
        ),
        (exact + b"\n0x1410              // stray", 0x1400, sites, 1),
    ):
        expect_value_error(lambda args=bad_args: parse_program(*args))

    # Digest and corpus metadata checks in check_corpus (inert synthetic files, no execution).
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fake_cli = root / "cli.bin"
        fake_cli.write_bytes(b"inert-cli")
        cli_sha = r49.digest(fake_cli)
        source_shas = {name: r49.digest(r49.R48 / name) for name in R48_SOURCES}
        exec_elf = make_elf(b"\xc3\x90\x90\x90", va=0x1400, flags=PF_R | r49.PF_X)
        exec_sha = hashlib.sha256(exec_elf).hexdigest()
        for lvl in r49.LEVELS:
            d = root / f"Rust-O{lvl}"
            d.mkdir()
            (d / "fixture.so").write_bytes(exec_elf)
        base_report = {
            "corpus": "r48",
            "vectors": len(vecs),
            "revium_sha256": cli_sha,
            "source_sha256": source_shas,
            "builds": [
                {
                    "family": "Rust",
                    "optimization": lvl,
                    "sha256": exec_sha,
                    "rows": [
                        {
                            "symbol": "rust_grid_choice",
                            "address": 0x1400,
                            "size": 4,
                            "function_sha256": "0" * 64,
                        }
                    ],
                }
                for lvl in r49.LEVELS
            ],
        }

        def run_bad_report(mutated):
            (root / "report.json").write_text(json.dumps(mutated), encoding="utf-8")
            expect_value_error(lambda: check_corpus(str(fake_cli), root))

        run_bad_report({**base_report, "revium_sha256": "0" * 64})
        run_bad_report({**base_report, "corpus": "r49"})
        run_bad_report({**base_report, "vectors": len(vecs) - 1})
        run_bad_report({**base_report, "source_sha256": {**source_shas, "grid.rs": "0" * 64}})
        bad_builds = json.loads(json.dumps(base_report))
        bad_builds["builds"][0]["sha256"] = "0" * 64
        run_bad_report(bad_builds)
        run_bad_report(base_report)  # function_sha256 mismatch

    print("self-test passed", flush=True)


if __name__ == "__main__":
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        sys.exit(self_test() or 0)
    if len(argv) != 2 or any(a.startswith("-") for a in argv):
        raise SystemExit("usage: grid.py CLI target/r49/LABEL-r48 | --self-test")
    rows = check_corpus(str(Path(argv[0]).resolve(strict=True)), Path(argv[1]).resolve(strict=True))
    sys.exit(int(any(r["status"] != "correct" for r in rows)))
