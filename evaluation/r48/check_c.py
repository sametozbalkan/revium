#!/usr/bin/env python3
"""Check C-like pseudocode on the scoreable rows of an existing corpus report."""

import argparse
import ast
import json
import operator
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
from oracle import CASES, MASK, VECTORS
from run import HERE, OUTPUT_LIMIT, digest, run, score

TEXT_LIMIT = 16_384
EXPR_LIMIT = 512
STATEMENT_LIMIT = 64
EXPR_NODE_LIMIT = 96
ROW = re.compile(r"(0x[0-9a-f]{1,16}(?:, 0x[0-9a-f]{1,16})*) {2,}(\S.*)")
SIGNATURE = re.compile(r"uint32_t sub_([0-9a-f]{1,16})\(([^()]*)\) \{")
ARGUMENT = re.compile(r"uint32_t (arg[12])")
ASSIGNMENT = re.compile(r"uint32_t ((?:value|saved)[0-9]{1,3}) = (.+);")
RETURN = re.compile(r"return (.+);")
TOKEN = re.compile(r"(?P<uint>(?:0x[0-9a-f]{1,8}|[0-9]{1,10}))u|"
                   r"[a-z][a-z0-9]*|<<|>>|[()+\-*&|^~ ]")
BINARY = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
    ast.LShift: operator.lshift, ast.RShift: operator.rshift,
}


def parse_expression(text):
    if len(text) > EXPR_LIMIT:
        raise ValueError("expression exceeds the size limit")
    tokens = []
    cursor = 0
    while cursor < len(text):
        token = TOKEN.match(text, cursor)
        if token is None:
            raise ValueError(f"unexpected token at offset {cursor} in {text!r}")
        tokens.append(token["uint"] or token[0])
        cursor = token.end()
    # CPython parses the shared arithmetic syntax into a tree. The visitor
    # below interprets only the explicitly supported nodes and operators.
    try:
        tree = ast.parse(" ".join(tokens), mode="eval")
    except SyntaxError as error:
        raise ValueError(f"invalid word expression {text!r}") from error
    if sum(1 for _ in ast.walk(tree)) > EXPR_NODE_LIMIT:
        raise ValueError("expression exceeds the AST node limit")
    return tree.body


def value(node, bindings):
    if isinstance(node, ast.Constant) and type(node.value) is int and 0 <= node.value <= MASK:
        return node.value
    if isinstance(node, ast.Name) and node.id in bindings:
        return bindings[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
        return MASK ^ value(node.operand, bindings)
    if isinstance(node, ast.BinOp) and type(node.op) in BINARY:
        left, right = value(node.left, bindings), value(node.right, bindings)
        if isinstance(node.op, (ast.LShift, ast.RShift)) and not 0 <= right < 32:
            raise ValueError("shift count outside a word")
        return BINARY[type(node.op)](left, right) & MASK
    raise ValueError(f"unsupported AST node or unbound name: {ast.dump(node)}")


def parse_program(data, address, known_sites):
    if len(data) > TEXT_LIMIT:
        raise ValueError("C-like output exceeds the size limit")
    lines = data.decode("ascii").splitlines()
    if not lines or not lines[0].startswith("C-like pseudocode    Blocks 1    "):
        raise ValueError("expected single-block C-like pseudocode")
    rows = []
    for line in lines[1:]:
        row = ROW.fullmatch(line)
        if row is None:
            if rows or line.startswith("0x"):
                raise ValueError(f"unexpected line in source-linked output: {line!r}")
            continue
        sites, code = row.groups()
        if any(int(site, 16) not in known_sites for site in sites.split(", ")):
            raise ValueError(f"source address outside the recorded listing: {sites}")
        rows.append(code)
    if not 3 <= len(rows) <= STATEMENT_LIMIT + 3 or rows[-1] != "}":
        raise ValueError("expected a bounded function with a closing brace")
    signature = SIGNATURE.fullmatch(rows[0])
    if signature is None or int(signature[1], 16) != address:
        raise ValueError("unexpected uint32_t function signature")
    args = []
    for declaration in signature[2].split(", ") if signature[2] else ():
        match = ARGUMENT.fullmatch(declaration)
        if match is None or match[1] in args:
            raise ValueError(f"unexpected argument declaration: {declaration!r}")
        args.append(match[1])
    ret = RETURN.fullmatch(rows[-2])
    if ret is None:
        raise ValueError("expected a final uint32_t return expression")
    declarations = []
    names = set(args)
    for statement in rows[1:-2]:
        if statement in ("// entry marker", "// alignment"):
            continue
        assignment = ASSIGNMENT.fullmatch(statement)
        if assignment is None or assignment[1] in names:
            raise ValueError(f"unexpected assignment: {statement!r}")
        declarations.append((assignment[1], parse_expression(assignment[2])))
        names.add(assignment[1])
    return args, declarations, parse_expression(ret[1])


def check(program, expected):
    args, declarations, ret = program
    for a, b in VECTORS:
        inputs = {"arg1": a, "arg2": b}
        bindings = {name: inputs[name] for name in args}
        for name, expression in declarations:
            bindings[name] = value(expression, bindings)
        actual, reference = value(ret, bindings), expected(a, b)
        if actual != reference:
            raise ValueError(f"input ({a:#x}, {b:#x}): rendered {actual:#x}, reference {reference:#x}")


def read_report(path):
    with path.open("rb") as source:
        data = source.read(OUTPUT_LIMIT + 1)
    if len(data) > OUTPUT_LIMIT:
        raise ValueError(f"report exceeds the size limit: {path}")
    return json.loads(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revium", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    cli = str(args.revium.resolve(strict=True))
    directory = args.report.resolve(strict=True).parent
    report = read_report(args.report)
    if digest(Path(cli)) != report["revium_sha256"]:
        raise ValueError("Revium executable differs from the SSA measurement")
    sources = ("parcel.c", "meter.cpp", "grid.rs", "oracle.py", "README.md", "run.py")
    if {name: digest(HERE / name) for name in sources} != report["source_sha256"]:
        raise ValueError("corpus or scoring files differ from the SSA measurement")
    totals = dict.fromkeys(("correct", "unsupported", "unscored", "incorrect"), 0)
    matrix = {(family, level) for family in CASES for level in (1, 2)}
    passed = failed = 0
    for build in report["builds"]:
        family, level = build["family"], build["optimization"]
        if (family, level) not in matrix:
            raise ValueError(f"unexpected or duplicated build: {(family, level)}")
        matrix.remove((family, level))
        folder = directory / f"{family}-O{level}"
        artifact = folder / "fixture.so"
        if digest(artifact) != build["sha256"]:
            raise ValueError(f"input digest differs from corpus report: {artifact}")
        expected = dict(CASES[family])
        for row in build["rows"]:
            name, address = row["symbol"], row["address"]
            reference = expected.pop(name)
            explanation = read_report(folder / f"{name}.explain.json")
            result = score(explanation, address, reference)
            if any(row.get(key) != val for key, val in result.items()):
                raise ValueError(f"stored result differs from replayed SSA for {name}")
            totals[result["status"]] += 1
            if result["status"] != "correct":
                continue
            try:
                listing = explanation["graph"]["lines"]
                data = run([cli, str(artifact), "pseudocode", "--start", hex(address), "--c-like"])
                program = parse_program(data, address, {int(site) for site in listing})
                check(program, reference)
            except (ValueError, RuntimeError) as error:
                failed += 1
                print(f"{family:4} O{level} {name}: {error}", file=sys.stderr)
            else:
                passed += 1
                print(f"{family:4} O{level} {name}: {len(VECTORS)} vectors matched")
        if expected:
            raise ValueError(f"missing cases for {family} O{level}: {', '.join(expected)}")
    if matrix or not passed + failed:
        raise ValueError("report lacks the complete matrix or any scoreable cases")
    if totals != report["totals"] or totals["incorrect"]:
        raise ValueError(f"inconsistent or incorrect SSA measurements: {totals}")
    print(f"C-like output: {passed} passed, {failed} failed")
    return int(failed != 0)


if __name__ == "__main__":
    sys.exit(main())
