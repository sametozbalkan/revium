"""Interpret bounded structured output, independently of the Rust SSA evaluator."""

import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r49"))
import check_c as c  # noqa: E402
import run as r49  # noqa: E402

CASES = {"r48": {"c_parcel_per_unit"}, "r49": {"orbit_phase", "orbit_apogee", "garden_yield"}}
SET = re.compile(r"(value\d{1,6}) = (.+);")
CONTROL = re.compile(r"(if|while) \((!?)(.+)\) \{")
SIGNED_PICK = re.compile(
    r"select32\(\(\(int32_t\)(arg[12]) (<=?) \(int32_t\)(arg[12])\), (arg[12]), (arg[12])\)"
)


def parse(text, root, sites, blocks):
    if len(text) > c.TEXT_LIMIT:
        raise ValueError("oversize projection")
    lines = text.decode("ascii").splitlines()
    if lines[0] != f"C-like pseudocode    Blocks {blocks}    {len(sites)} / {len(sites)} modeled":
        raise ValueError("incomplete projection")
    code, seen = [], set()
    for line in lines[1:]:
        row = c.ROW.fullmatch(line)
        if row is None:
            if code or line.lstrip().startswith("0x"):
                raise ValueError("unlinked statement")
            continue
        addresses = [int(a, 16) for a in row[1].split(", ")]
        if len(set(addresses)) != len(addresses):
            raise ValueError("duplicate address in row")
        seen.update(addresses)
        code.append(row[2])
    if seen != sites or not 3 <= len(code) <= c.STATEMENT_LIMIT + 3:
        raise ValueError("inconsistent source coverage or statement budget")
    if code.pop(0) != f"uint32_t sub_{root:x}(uint32_t arg1, uint32_t arg2) {{" or code.pop() != "}":
        raise ValueError("unexpected signature or exit")
    code = [s for s in code if s not in ("// entry marker", "// alignment")]
    code.reverse()

    def block(names, depth):
        if depth > 4:
            raise c.Unscored("nesting budget")
        body = []
        while code and code[-1] not in ("}", "} else {"):
            line = code.pop()
            if m := CONTROL.fullmatch(line):
                kind, negate, expr = m.groups()
                test = c.parse_expression(expr, names)
                if test[0] != "bool":
                    raise c.Unscored("non-boolean guard")
                yes = block(names.copy(), depth + 1)
                no = []
                if code and code[-1] == "} else {" and kind == "if":
                    code.pop()
                    no = block(names.copy(), depth + 1)
                if not code or code.pop() != "}" or not yes:
                    raise c.Unscored("invalid block")
                body.append((kind, test, bool(negate), yes, no))
                continue
            if m := c.RETURN.fullmatch(line):
                target, expr = None, m[1]
                if code and code[-1] not in ("}", "} else {"):
                    raise c.Unscored("unreachable text")
            elif m := c.ASSIGNMENT.fullmatch(line):
                kind, target, expr = m.groups()
                if kind != "uint32_t" or target in names or not c.NAMES["word"].fullmatch(target):
                    raise c.Unscored("invalid declaration")
            elif (m := SET.fullmatch(line)) and m[1] in names:
                target, expr = m.groups()
            else:
                raise c.Unscored(f"unrecognized statement {line!r}")
            if pick := SIGNED_PICK.fullmatch(expr):
                tree = ("word", "signed_pick", pick.groups())
            else:
                tree = c.parse_expression(expr, names)
            if tree[0] != "word":
                raise c.Unscored("word required")
            if target:
                names[target] = "word"
            body.append(("assign", target, tree))
        return body

    body = block({"arg1": "word", "arg2": "word"}, 0)
    if code:
        raise c.Unscored("unbalanced braces")
    return body


def signed(v):
    return v - 2**32 if v >= 2**31 else v


def interpret(body, a, b):
    env = {"arg1": a, "arg2": b}
    budget = 1024

    def execute(rows):
        nonlocal budget
        for kind, *args in rows:
            budget -= 1
            if budget < 0:
                raise c.Unscored("statement budget exceeded")
            if kind == "assign":
                name, expr = args
                if expr[1] == "signed_pick":
                    x, op, y, left, right = expr[2]
                    test = c.COMPARE[op](signed(env[x]), signed(env[y]))
                    value = env[left if test else right]
                else:
                    value = c.value(expr, env)
                if name is None:
                    return value
                env[name] = value
            else:
                test, negate, yes, no = args
                while True:
                    take = c.value(test, env) != negate
                    result = execute(yes if take else no)
                    if result is not None:
                        return result
                    if kind != "while" or not take:
                        break
        return None

    result = execute(body)
    if result is None:
        raise c.Unscored("missing return")
    return result


def verify(cli, image, args, formula, pairs):
    report = json.loads(r49.run([cli, str(image), "explain", *args, "--json"]))
    graph = report["graph"]
    if args and graph["root"] != int(args[-1], 16):
        raise ValueError("wrong root")
    if "Ready" not in report["flow"]:
        raise ValueError("incomplete flow")
    data = r49.run([cli, str(image), "pseudocode", *args, "--c-like"])
    sites = set(map(int, graph["lines"]))
    body = parse(data, graph["root"], sites, len(graph["blocks"]))
    for a, b in pairs:
        actual = interpret(body, a, b)
        if actual != formula(a, b):
            raise ValueError((image, args, a, b, actual, formula(a, b)))
    return dict(vectors=len(pairs), sites=len(sites), status="correct")


def corpus(cli, folder):
    report = c.read_report(folder / "report.json")
    name = report["corpus"]
    cases, pairs = r49.load_corpus(name)
    if r49.digest(Path(cli)) != report["revium_sha256"] or report["vectors"] != len(pairs):
        raise ValueError("mismatched executable or vectors")
    root = r49.R48 if name == "r48" else r49.HERE
    if any(r49.digest(root / n) != h for n, h in report["source_sha256"].items()):
        raise ValueError("source identity mismatch")
    checked = {}
    for build in report["builds"]:
        level, family = build["optimization"], build["family"]
        image = folder / f"{family}-O{level}" / "fixture.so"
        if r49.digest(image) != build["sha256"]:
            raise ValueError("changed image")
        for row in build["rows"]:
            symbol = row["symbol"]
            if symbol not in CASES[name]:
                continue
            if r49.symbols(image, {symbol})[symbol] != (row["address"], row["size"]):
                raise ValueError("symbol mismatch")
            raw = image.read_bytes()
            if (
                hashlib.sha256(
                    r49.function_bytes(raw, r49.load_segments(raw), row["address"], row["size"])
                ).hexdigest()
                != row["function_sha256"]
            ):
                raise ValueError("changed function")
            key = f"{symbol}-O{level}"
            if key in checked:
                raise ValueError("duplicate row")
            checked[key] = verify(
                cli, image, ["--start", hex(row["address"])], dict(cases[family])[symbol], pairs
            )
    if set(checked) != {f"{symbol}-O{i}" for symbol in CASES[name] for i in r49.LEVELS}:
        raise ValueError("incomplete controls")
    return checked


def fixtures(cli, folder):
    edge = [0, 1, 2, 127, 255, 256, 2**31 - 1, 2**31, 2**31 + 1, 2**32 - 1]

    def choose(a, b):
        v = min(signed(a), signed(b)) & c.WORD_MAX
        return v if b == 0 or v == a else v ^ 255

    def count(a, b):
        for i in range(b, 0, -1):
            a = (37 * a + i) & c.WORD_MAX
        return a

    return {
        name + suffix: verify(
            cli, folder / (name + suffix + ".bin"), [], fn, [(a, b) for a in edge for b in inputs]
        )
        for suffix in ("", "-pe")
        for name, fn, inputs in (("range", choose, edge), ("countdown", count, range(65)))
    }


def self_test():
    src = b"""C-like pseudocode    Blocks 3    2 / 2 modeled
0x100  uint32_t sub_100(uint32_t arg1, uint32_t arg2) {
0x100  if (!(arg2 == 0u)) {
0x101  return div32(arg1, arg2);
0x101  }
0x101  return arg2;
0x101  }"""

    def read(data):
        return parse(data, 256, {256, 257}, 3)

    body = read(src)
    assert interpret(body, 10, 2) == 5 and interpret(body, 10, 0) == 0
    for bad in (
        src.replace(b"0x101", b"0x102"),
        src.replace(b"0x101", b"0x100"),
        src.replace(b"div32", b"run"),
        src.replace(b"arg2 ==", b"unknown =="),
        src.replace(b"0x101  }", b"}"),
    ):
        try:
            read(bad)
        except (ValueError, c.Unscored):
            continue
        raise AssertionError("accepted malformed projection")
    for bad in (
        src.replace(b"if (!", b"if ("),
        src.replace(b"if (!(arg2 == 0u)) {", b"while ((arg2 == 0u)) {").replace(
            b"return div32(arg1, arg2);", b"uint32_t value0 = arg1;"
        ),
    ):
        try:
            interpret(read(bad), 1, 0)
        except c.Unscored:
            continue
        raise AssertionError("execution should stop")
    print("path self-test passed")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use assertions")
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        exe, old, new, demos = sys.argv[1:]
        print(
            json.dumps(
                {**corpus(exe, Path(old)), **corpus(exe, Path(new)), **fixtures(exe, Path(demos))}, indent=2
            )
        )
