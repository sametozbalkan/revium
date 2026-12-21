"""Read only the frozen printed grammar. Never execute input bytes or pseudocode."""

import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r414"))
import frames  # noqa: E402

HERE = Path("target/r415")
MASK = (1 << 64) - 1
SIGN = 1 << 63
VALUES = (0, 1, 2, (1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
          SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK)
run = frames.run
study = frames.study


def read(body, kind):
    """Check the data dependencies before interpreting the operation constants."""
    if kind == "ledger":
        load, add, store, ret = body
        a = re.fullmatch(r"uint64_t (wide\d+) = read_le64\(arg1 \+ (0x[0-9a-f]+)u\);", load)
        assert a
        b = re.fullmatch(rf"uint64_t (wide\d+) = \({a[1]} \+ arg2\);", add)
        assert b and b[1] != a[1] and ret == f"return {b[1]};"
        c = re.fullmatch(rf"store_le64\(arg1 \+ (0x[0-9a-f]+)u, {b[1]}\);", store)
        assert c

        def execute(x, y):
            memory = {8: x, 16: 99}
            result = (memory[int(a[2], 16)] + y) & MASK
            memory[int(c[1], 16)] = result
            return result, memory
    elif kind == "mixed":
        assert body == ["return ((uint64_t)((uint32_t)arg1) + arg2);"]

        def execute(x, y):
            return ((x & 0xffffffff) + y) & MASK
    else:
        calc, choose, ret = body
        a = re.fullmatch(r"uint64_t (wide\d+) = \(\(arg1 \+ arg2\) - (\d+)ull\);", calc)
        assert a
        b = re.fullmatch(rf"uint64_t (wide\d+) = select64\(\((\(int64_t\))?{a[1]} < "
                         rf"(\(int64_t\))?arg1\), arg2, {a[1]}\);", choose)
        assert b and b[1] != a[1] and b[2] == b[3] and ret == f"return {b[1]};"

        def execute(x, y):
            total = (x + y - int(a[2])) & MASK
            sign = SIGN if b[2] else 0
            return y if total ^ sign < x ^ sign else total

    for x in VALUES:
        for y in VALUES:
            total = (x + y - 1) % (1 << 64)
            signed = lambda n: n if n < SIGN else n - (1 << 64)
            less = signed(total) < signed(x) if kind == "tally" else total < x
            summed = (x + y) % (1 << 64)
            expected = {"ledger": (summed, {8: x, 16: summed}),
                        "mixed": ((x % (1 << 32)) + y) % (1 << 64)}.get(kind, y if less else total)
            assert execute(x, y) == expected, (kind, x, y)
    return len(VALUES) ** 2


def fixture(cli, pe, kind, tmp):
    suffix = "-pe" if pe else ""
    name = kind + suffix
    image = HERE / (name + ".bin")
    if kind in ("unsigned", "mixed"):
        data = bytearray((HERE / ("tally" + suffix + ".bin")).read_bytes())
        start = 0x200 if pe else 0x100
        if kind == "unsigned":
            assert data[start + 15] == 0x4c
            data[start + 15] = 0x42
        else:
            data[start:start + 9] = bytes.fromhex(
                "48 89 c8 89 c0 48 01 d0 c3" if pe else "48 89 f8 89 c0 48 01 f0 c3")
        image = tmp / (name + ".bin")
        image.write_bytes(data)
    root = 0x140001000 if pe else 0x2000
    report = json.loads(run(cli, image, "explain", "--json"))
    view = json.loads(run(cli, image, "memory", "--json"))
    assert view["root"] == root
    code = run(cli, image, "pseudocode", "--c-like").decode()
    sites = set(map(int, report["graph"]["lines"]))
    checks = dict(sha256=study.paths.r49.digest(image), sites=len(sites))
    index = ("rdx" if pe else "rsi") if kind == "stride" else None
    expected = {"stride": [(0, "Read", 24)], "ledger": [(0, "Read", 8), (7, "Write", 16)]}.get(kind, [])
    assert len(view["operands"]) == len(expected)
    for row, (delta, action, disp) in zip(view["accesses"], expected, strict=True):
        assert row["site"] == root + delta and row["action"] == action and row["data"] is None
        assert row["verified"] == (kind == "ledger") and row["bits"] == 64
        assert view["operands"][str(row["site"])] == dict(
            base="rcx" if pe else "rdi", index=index, scale=8 if index else 1,
            displacement=disp, bits=64, segment=None)
    if kind == "stride":
        assert "Partial" in report["flow"] and view["accesses"][0]["kind"] == "Decoded"
        assert code.startswith("Partial analysis") and "return " not in code
        return name, dict(**checks, status="symbolic")
    assert "Ready" in report["flow"] and view["partial"] is None
    rows = [m for line in code.splitlines() if (m := study.paths.c.ROW.fullmatch(line))]
    assert {int(a, 16) for m in rows for a in m[1].split(", ")} == sites
    ty = "uintptr_t" if kind == "ledger" else "uint64_t"
    assert rows[0][2] == f"uint64_t sub_{root:x}({ty} arg1, uint64_t arg2) {{"
    assert rows[-1][2] == "}"
    body = [r[2] for r in rows[1:-1]]
    vectors = read(body, kind)
    # A plausible but wrong change must not survive the reader.
    wrong = {"tally": ("1ull", "2ull"), "unsigned": ("1ull", "0ull"),
             "mixed": ("uint32_t", "uint64_t"), "ledger": ("0x10u", "0x8u")}[kind]
    try:
        read([line.replace(*wrong) for line in body], kind)
    except AssertionError:
        pass
    else:
        raise AssertionError("mutated projection accepted")
    return name, dict(**checks, status="correct", vectors=vectors)


def check(cli):
    with TemporaryDirectory(dir=HERE) as tmp:
        return dict(fixture(cli, pe, kind, Path(tmp)) for pe in (False, True)
                    for kind in ("tally", "unsigned", "mixed", "ledger", "stride"))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    print(json.dumps(check(Path(sys.argv[1])), indent=2))
