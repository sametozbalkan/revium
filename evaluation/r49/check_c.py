#!/usr/bin/env python3
"""Independently check the bounded unsigned arithmetic in Revium's C-like output."""

import argparse
import hashlib
import json
import operator
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True

from interpret import score
from run import (
    HERE, LEVELS, OUTPUT_LIMIT, R48, SOURCES, STATUSES, digest, function_bytes,
    load_corpus, load_segments, run, symbols,
)

WORD_MAX = (1 << 32) - 1
TEXT_LIMIT = 16_384
EXPR_LIMIT = 512
STATEMENT_LIMIT = 64
TOKEN_LIMIT = 96
HEADER = re.compile(r"C-like pseudocode    Blocks ([0-9]{1,4})    [0-9]+ / ([0-9]+) modeled")
ROW = re.compile(r"(0x[0-9a-f]{1,16}(?:, 0x[0-9a-f]{1,16})*) {2,}(\S.*)")
SIGNATURE = re.compile(r"([a-z0-9_]+) sub_([0-9a-f]{1,16})\(([^()]*)\) \{")
ARGUMENT = re.compile(r"uint32_t (arg[12])")
ASSIGNMENT = re.compile(r"(uint32_t|uint64_t|bool) ([a-z]+[0-9]{1,6}) = (.+);")
RETURN = re.compile(r"return (.+);")
TOKEN = re.compile(r"(?P<uint>(?:0x[0-9a-f]{1,8}|[0-9]{1,10})u)\b|[a-z][a-z0-9_]*|"
                   r"<<|>>|<=|==|[<()+\-*&|^~,]| +")
TYPES = {"uint32_t": "word", "uint64_t": "wide", "bool": "bool"}
NAMES = {
    "word": re.compile(r"(?:value|saved)[0-9]{1,6}"),
    "wide": re.compile(r"wide[0-9]{1,6}"),
    "bool": re.compile(r"test[0-9]{1,6}"),
}
COMPARE = {"<": operator.lt, "<=": operator.le, "==": operator.eq}
BINARY = {
    "+": operator.add, "-": operator.sub, "*": operator.mul,
    "&": operator.and_, "|": operator.or_, "^": operator.xor,
    "<<": operator.lshift, ">>": operator.rshift,
}
# C precedence matters when a comparison touches bitwise operations.
PRECEDENCE = {"|": 1, "^": 2, "&": 3, "==": 4, "<": 5, "<=": 5,
              "<<": 6, ">>": 6, "+": 7, "-": 7, "*": 8}
INTRINSICS = {
    "rotate_left32": ("word", ("word", "word")),
    "rotate_right32": ("word", ("word", "word")),
    "select32": ("word", ("bool", "word", "word")),
    "mul_wide32": ("wide", ("word", "word")),
    "upper32": ("word", ("wide",)),
    "div32": ("word", ("word", "word")),
}


class Unscored(ValueError):
    pass


def parse_expression(expression, bindings):
    if len(expression) > EXPR_LIMIT:
        raise Unscored("expression exceeds the length limit")
    tokens = []
    cursor = 0
    while cursor < len(expression):
        match = TOKEN.match(expression, cursor)
        if match is None:
            raise Unscored(f"unsupported token at offset {cursor} in {expression!r}")
        if not match[0].isspace():
            tokens.append(match[0])
        cursor = match.end()
    if len(tokens) > TOKEN_LIMIT:
        raise Unscored("expression exceeds the token limit")
    tokens.reverse()

    def peek():
        return tokens[-1] if tokens else ""

    def take(expected):
        if peek() != expected:
            raise Unscored(f"expected {expected!r} in {expression!r}")
        tokens.pop()

    def primary():
        if not tokens:
            raise Unscored("missing expression operand")
        token = tokens.pop()
        if token == "(":
            if peek() == "uint32_t":
                take("uint32_t")
                take(")")
                operand = primary()
                if operand[0] not in ("word", "wide"):
                    raise Unscored("unsigned word cast needs a numeric value")
                return "word", "cast32", (operand,)
            node = binary(1)
            take(")")
            return node
        if token == "~":
            operand = primary()
            if operand[0] != "word":
                raise Unscored("bitwise complement needs a word")
            return "word", token, (operand,)
        if token[0].isdigit():
            value = int(token[:-1], 16 if token.startswith("0x") else 10)
            if value > WORD_MAX or (token.startswith("0") and token[1] not in "xu"):
                raise Unscored("literal outside the decimal or hexadecimal unsigned word syntax")
            return "word", "literal", value
        if peek() == "(":
            if token not in INTRINSICS:
                raise Unscored(f"unsupported intrinsic {token}")
            result, arg_types = INTRINSICS[token]
            take("(")
            arguments = []
            for index, kind in enumerate(arg_types):
                if index:
                    take(",")
                argument = binary(1)
                if argument[0] != kind:
                    raise Unscored(f"operand {index + 1} of {token} needs {kind}")
                arguments.append(argument)
            take(")")
            return result, token, arguments
        if token not in bindings:
            raise Unscored(f"unsupported or unbound value {token!r}")
        return bindings[token], "binding", token

    def binary(minimum):
        left = primary()
        while PRECEDENCE.get(peek(), 0) >= minimum:
            op = tokens.pop()
            right = binary(PRECEDENCE[op] + 1)
            if left[0] != "word" or right[0] != "word":
                raise Unscored(f"operator {op} needs unsigned word operands")
            left = ("bool" if op in COMPARE else "word"), op, (left, right)
        return left

    tree = binary(1)
    if tokens:
        raise Unscored(f"unexpected token {peek()!r} in {expression!r}")
    return tree


def value(node, bindings):
    _, op, operands = node
    if op == "literal":
        return operands
    if op == "binding":
        return bindings[operands]
    args = [value(child, bindings) for child in operands]
    if op in COMPARE:
        return COMPARE[op](*args)
    if op in BINARY:
        if op in ("<<", ">>") and not 0 <= args[1] < 32:
            raise Unscored("shift count outside a word")
        return BINARY[op](*args) & WORD_MAX
    if op == "~":
        return args[0] ^ WORD_MAX
    if op == "cast32":
        return args[0] & WORD_MAX
    if op in ("rotate_left32", "rotate_right32"):
        word, count = args
        shift = (count if op == "rotate_left32" else -count) & 31
        return ((word << shift) | (word >> ((-shift) & 31))) & WORD_MAX
    if op == "select32":
        return args[1] if args[0] else args[2]
    if op == "mul_wide32":
        return args[0] * args[1]
    if op == "upper32":
        return args[0] >> 32
    if op == "div32":
        if args[1] == 0:
            raise Unscored("unsigned division reached a zero divisor")
        return args[0] // args[1]
    raise ValueError(f"unknown expression node {op}")


def parse_program(data, address, known_sites, blocks):
    if len(data) > TEXT_LIMIT:
        raise Unscored("C-like output exceeds the size limit")
    lines = data.decode("ascii").splitlines()
    header = HEADER.fullmatch(lines[0]) if lines else None
    if header is None or (int(header[1]), int(header[2])) != (blocks, len(known_sites)):
        raise ValueError("C-like header disagrees with the recorded control flow or listing")
    rows = []
    for line in lines[1:]:
        row = ROW.fullmatch(line)
        if row is None:
            if rows or line.lstrip().startswith("0x"):
                raise ValueError(f"unexpected line in source-linked output: {line!r}")
            continue
        sites, code = row.groups()
        if any(int(site, 16) not in known_sites for site in sites.split(", ")):
            raise ValueError(f"source address outside the recorded listing: {sites}")
        rows.append(code)
    if not rows or rows[-1] != "}":
        raise ValueError("expected a source-linked function with a closing brace")
    signature = SIGNATURE.fullmatch(rows[0])
    if signature is None or int(signature[2], 16) != address:
        raise ValueError("C-like function signature does not identify the recorded entry address")
    if signature[1] != "uint32_t":
        raise Unscored(f"unsupported return type {signature[1]}")
    if not 3 <= len(rows) <= STATEMENT_LIMIT + 3:
        raise Unscored("C-like function outside the statement budget")

    args = []
    for declaration in signature[3].split(", ") if signature[3] else ():
        match = ARGUMENT.fullmatch(declaration)
        if match is None or match[1] in args:
            raise Unscored(f"unsupported argument declaration: {declaration!r}")
        args.append(match[1])
    if blocks != 1:
        return args, [], parse_paths(rows[1:-1], dict.fromkeys(args, "word"), blocks)
    ret = RETURN.fullmatch(rows[-2])
    if ret is None:
        raise Unscored("no final word-valued return")

    declarations = []
    bindings = dict.fromkeys(args, "word")
    for statement in rows[1:-2]:
        if statement in ("// entry marker", "// alignment"):
            continue
        assignment = ASSIGNMENT.fullmatch(statement)
        if assignment is None:
            raise Unscored(f"unsupported statement: {statement!r}")
        kind, name, expression = assignment.groups()
        kind = TYPES[kind]
        if name in bindings or not NAMES[kind].fullmatch(name):
            raise Unscored(f"unsupported or repeated binding {name!r}")
        tree = parse_expression(expression, bindings)
        if tree[0] != kind:
            raise Unscored(f"initializer type disagrees with {name!r}")
        declarations.append((name, tree))
        bindings[name] = kind
    return_tree = parse_expression(ret[1], bindings)
    if return_tree[0] != "word":
        raise Unscored("return expression is outside the unsigned word subset")
    return args, declarations, return_tree


def parse_paths(rows, types, blocks):
    """Accept two exact grammars. Reject stray statements and unknown paths."""
    rows = [r for r in rows if r not in ("// entry marker", "// alignment")]

    def take(pattern):
        match = re.fullmatch(pattern, rows.pop(0)) if rows else None
        if not match:
            raise Unscored(f"unrecognized control flow ({blocks} blocks)")
        return match

    def typed(text, kind):
        tree = parse_expression(text, types)
        if tree[0] != kind:
            raise Unscored("incorrect path expression type")
        return tree

    def declaration_list():
        out = []
        while rows and ASSIGNMENT.fullmatch(rows[0]):
            kind, name, expr = take(ASSIGNMENT).groups()
            if kind != "uint32_t" or name in types or not NAMES["word"].fullmatch(name):
                raise Unscored("unsupported path binding")
            out.append((name, typed(expr, "word")))
            types[name] = "word"
        return out

    def guard():
        return typed(take(r"if \((.+)\) \{")[1], "bool")

    def ret():
        return typed(take(RETURN)[1], "word")

    prefix = declaration_list()
    test, first = guard(), ret()
    if blocks == 3:
        take(r"\} else \{")
        second = ret()
        take(r"\}")
        if rows:
            raise Unscored("unexpected code after branch")
        return ("paths", prefix, test, first, second, None)
    if blocks != 4:
        raise Unscored("unsupported control flow")
    take(r"\}")
    init = declaration_list()
    take(r"for \(;;\) \{")
    body = declaration_list()
    stop, second = guard(), ret()
    take(r"\}")
    updates = []
    while rows and rows[0] != "}":
        dst, src = take(r"(value\d+) = (value\d+);").groups()
        if dst not in dict(init) or src not in dict(body):
            raise Unscored("unrecognized loop update")
        updates.append((dst, src))
    take(r"\}")
    if rows or not updates or len(dict(updates)) != len(updates):
        raise Unscored("unexpected loop structure")
    return ("paths", prefix, test, first, second, (init, body, stop, updates))


def evaluate_paths(program, bindings):
    _, prefix, test, first, second, loop = program

    def assign(statements):
        for name, expr in statements:
            bindings[name] = value(expr, bindings)

    assign(prefix)
    if value(test, bindings):
        return value(first, bindings)
    if loop is None:
        return value(second, bindings)
    init, body, stop, updates = loop
    assign(init)
    for _ in range(64):
        assign(body)
        if value(stop, bindings):
            return value(second, bindings)
        for dst, src in updates:
            bindings[dst] = bindings[src]
    raise Unscored("loop exceeded 64 iterations")


def score_program(program, expected, vectors):
    args, declarations, ret = program
    for a, b in vectors:
        inputs = {"arg1": a, "arg2": b}
        bindings = {name: inputs[name] for name in args}
        for name, expression in declarations:
            bindings[name] = value(expression, bindings)
        actual = evaluate_paths(ret, bindings) if ret[0] == 'paths' else value(ret, bindings)
        reference = expected(a, b)
        if type(reference) is not int or not 0 <= reference <= WORD_MAX:
            raise ValueError("source oracle outside unsigned word")
        if actual != reference:
            return {"status": "incorrect", "inputs": [a, b], "actual": actual, "expected": reference}
    return {"status": "correct", "vectors": len(vectors)}


def read_report(path):
    with path.open("rb") as source:
        data = source.read(OUTPUT_LIMIT + 1)
    if len(data) > OUTPUT_LIMIT:
        raise ValueError(f"report exceeds the size limit: {path}")
    return json.loads(data)


def check_projection(cli, artifact, address, explanation, status, expected, vectors):
    if status == "unsupported":
        return {"status": "unsupported", "reason": explanation["flow"]["Partial"]}
    data = run([cli, str(artifact), "pseudocode", "--start", hex(address), "--c-like"])
    sites = {int(site) for site in explanation["graph"]["lines"]}
    flow = explanation["flow"]["Ready"]
    try:
        if flow.get("call") is not None:
            raise Unscored("interprocedural control flow")
        program = parse_program(data, address, sites, len(flow["nodes"]))
        return score_program(program, expected, vectors)
    except Unscored as error:
        return {"status": "unscored", "reason": str(error)}


def check_report(cli, report_path):
    report = read_report(report_path)
    corpus = report["corpus"]
    if corpus not in SOURCES:
        raise ValueError(f"unexpected corpus {corpus!r}")
    cases, vectors = load_corpus(corpus)
    if report["vectors"] != len(vectors) or not vectors:
        raise ValueError("unexpected oracle vector count")
    if digest(Path(cli)) != report["revium_sha256"]:
        raise ValueError("Revium executable differs from the SSA measurement")
    root = R48 if corpus == "r48" else HERE
    sources = (*SOURCES[corpus].values(), "oracle.py")
    sources += ("README.md", "run.py") if corpus == "r48" else ("vectors.py",)
    if {name: digest(root / name) for name in sources} != report["source_sha256"]:
        raise ValueError("corpus sources differ from the SSA measurement")
    if {name: digest(HERE / name) for name in ("run.py", "interpret.py")} != report["runner_sha256"]:
        raise ValueError("scoring scripts differ from the SSA measurement")

    ssa_totals = dict.fromkeys(STATUSES, 0)
    totals = dict.fromkeys(STATUSES, 0)
    matrix = {(family, level) for family in cases for level in LEVELS}
    rows = []
    for build in report["builds"]:
        family, level = build["family"], build["optimization"]
        if (family, level) not in matrix:
            raise ValueError(f"unexpected or duplicated build: {(family, level)}")
        matrix.remove((family, level))
        folder = report_path.parent / f"{family}-O{level}"
        artifact = folder / "fixture.so"
        image = artifact.read_bytes()
        if hashlib.sha256(image).hexdigest() != build["sha256"]:
            raise ValueError(f"input digest differs from corpus report: {artifact}")
        segments = load_segments(image)
        expected = dict(cases[family])
        ranges = symbols(artifact, expected.keys())
        for row in build["rows"]:
            name, address = row["symbol"], row["address"]
            if name not in expected or ranges[name] != (address, row["size"]):
                raise ValueError(f"unexpected symbol or text range in {folder}: {name!r}")
            reference = expected.pop(name)
            code = function_bytes(image, segments, address, row["size"])
            if hashlib.sha256(code).hexdigest() != row["function_sha256"]:
                raise ValueError(f"text digest differs from corpus report: {name}")
            explanation = read_report(folder / f"{name}.explain.json")
            ssa = score(explanation, address, reference, vectors)
            if any(row.get(key) != val for key, val in ssa.items()):
                raise ValueError(f"stored result differs from replayed SSA for {name}")
            ssa_totals[ssa["status"]] += 1
            result = check_projection(cli, artifact, address, explanation, ssa["status"],
                                      reference, vectors)
            totals[result["status"]] += 1
            rows.append({"family": family, "optimization": level, "symbol": name,
                         "address": address, **result})
            print(f"{family:4} O{level} {name:24} {result}", flush=True)
        if expected:
            raise ValueError(f"missing cases for {family} O{level}: {', '.join(expected)}")
    if matrix or ssa_totals != report["totals"]:
        raise ValueError(f"incomplete matrix or inconsistent SSA results: {ssa_totals}")
    return {"corpus": corpus, "measurement_sha256": digest(report_path),
            "checker_sha256": digest(Path(__file__)), "totals": totals, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revium", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="new path for a JSON report")
    args = parser.parse_args()
    cli = str(args.revium.resolve(strict=True))
    report = check_report(cli, args.report.resolve(strict=True))
    if args.output is not None:
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    print(f"C-like output: {report['totals']}")
    return int(report["totals"]["incorrect"] != 0)


if __name__ == "__main__":
    sys.exit(main())
