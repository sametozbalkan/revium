#!/usr/bin/env python3
"""Independent check for R4.11 two-call x86-64 arithmetic chains (ELF and PE)."""

import argparse, json, random, re, sys, unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "r49"))

import check_c
from run import run
from vectors import VECTORS

HEADER = re.compile(r"C-like pseudocode    Blocks (\d{1,4})    (\d+) / (\d+) modeled")
ENTER = re.compile(r"// enter sub_([0-9a-f]{1,16})")
RESUME = re.compile(r"// resume at 0x([0-9a-f]{1,16})")
PARTIAL = re.compile(r"Modeled (\d+) / (\d+) instructions\. Use explain for local effects or structure for the complete bounded listing\.")
SEED, RANDOM_PAIRS = 0x411, 256


def require(cond, message, exc=ValueError):
    if not cond:
        raise exc(message)

def expected(a, b):
    return ((a + 3) * b + 9) & check_c.WORD_MAX

def test_vectors():
    rng = random.Random(SEED)
    wrap = tuple((0xFFFFFFFD, b) for b in (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF))
    return VECTORS + wrap + tuple((rng.getrandbits(32), rng.getrandbits(32)) for _ in range(RANDOM_PAIRS))


def check_calls(calls, graph, lines, traces, nodes, close_sites):
    require(not graph.get("gaps") and not graph.get("local_only"), "incomplete control-flow graph")
    call_edges = [(e["from"], e.get("to")) for e in graph["edges"] if e["kind"] == "Call"]
    next_edges = {(e["from"], e["to"]) for e in graph["edges"] if e["kind"] == "Next" and e.get("to") is not None}
    (s1, t1, l1, r1), (s2, t2, l2, r2) = calls
    require(all(d is not None for _, d in call_edges) and s1 != s2 and r1 != r2 and len(call_edges) == 2 and set(call_edges) == {(s1, t1), (s2, t2)}, "direct Call edge mismatch")
    root, functions, blocks = graph["root"], {int(va) for va in graph["functions"]}, {b["start"]: b for b in graph["blocks"]}
    require([n["start"] for n in nodes] == [root, t1, r1, t2, r2] and set(blocks) == {root, t1, r1, t2, r2}, "block order mismatch")
    for start, last, owner in ((root, s1, root), (t1, l1, t1), (r1, s2, root), (t2, l2, t2)):
        require(blocks[start]["last"] == last and blocks[start]["owners"] == [owner], "block boundary or owner mismatch")
    tail = blocks[r2]
    require(tail["owners"] == [root] and close_sites == [tail["last"]], "tail block disagrees with closing brace")
    for site, target, _, resume in calls:
        require(target not in (root, resume) and target in functions, "invalid callee target")
        require(resume in lines and (site, resume) in next_edges and site + len(lines[site]["bytes"]) == resume, "resume address mismatch")
    for key, va, raw in ((root, s1, {"DirectCall": t1}), (t1, l1, "Return"),
                         (r1, s2, {"DirectCall": t2}), (t2, l2, "Return"), (r2, tail["last"], "Return")):
        tr = traces.get(str(key))
        require(tr and not tr.get("skipped") and tr["steps"] and tr["steps"][-1]["source"]["va"] == va and tr["steps"][-1]["raw"] == raw, "trace disagrees with call chain")


def verify(data, explanation, *, abi=None, vectors=None):
    require(len(data) <= check_c.TEXT_LIMIT, "C-like output exceeds size limit", check_c.Unscored)
    graph, traces, flow = explanation["graph"], explanation["traces"], explanation["flow"]
    require(isinstance(flow, dict) and len(flow) == 1, "invalid flow object")
    lines, root = {int(k): v for k, v in graph["lines"].items()}, graph["root"]
    require(isinstance(root, int) and root in lines and all(v.get("va") == k and v.get("bytes") for k, v in lines.items()), "invalid explain listing")
    text = data.decode("ascii").splitlines()
    if "Partial" in flow:
        reason = flow["Partial"]
        require(isinstance(reason, str) and reason and len(text) == 2 and text[0] == f"Partial analysis    {reason}", "partial output disagrees with explain JSON")
        m = PARTIAL.fullmatch(text[1])
        require(m is not None and int(m[2]) == len(lines) and 0 <= int(m[1]) <= len(lines), "invalid partial coverage line")
        return {"status": "partial", "reason": reason, "modeled": int(m[1]), "total": int(m[2])}
    require("Ready" in flow, "unexpected flow tag")
    nodes = flow["Ready"]["nodes"]
    hdr = HEADER.fullmatch(text[0]) if text else None
    require(hdr is not None and (int(hdr[1]), int(hdr[2]), int(hdr[3])) == (len(nodes), len(lines), len(lines)) and len(nodes) == 5, "header mismatch")
    preamble, rows = [], []
    for line in text[1:]:
        row = check_c.ROW.fullmatch(line)
        if row is None:
            require(not rows and not line.lstrip().startswith("0x"), f"unexpected source-linked line: {line!r}")
            preamble.append(line)
            continue
        sites = [int(s, 16) for s in row[1].split(", ")]
        require(len(set(sites)) == len(sites) and all(s in lines for s in sites), f"unknown source link: {row[1]}")
        rows.append((sites, row[2]))
    require(abi is None or f"Possible integer inputs under {abi} (ABI assumption)" in preamble, f"missing ABI hint: {abi}")
    require(rows and rows[-1][1] == "}" and 3 <= len(rows) <= check_c.STATEMENT_LIMIT + 3, "invalid function envelope")
    sig = check_c.SIGNATURE.fullmatch(rows[0][1])
    require(sig is not None and int(sig[2], 16) == root and len(rows[0][0]) == 1 and root in lines[rows[0][0][0]]["owners"], "signature mismatch")
    require(sig[1] == "uint32_t", f"unsupported return type {sig[1]}", check_c.Unscored)
    arg_matches = [check_c.ARGUMENT.fullmatch(d) for d in (sig[3].split(", ") if sig[3] else ())]
    require(all(arg_matches) and len({m[1] for m in arg_matches}) == len(arg_matches), "unsupported arguments", check_c.Unscored)
    args = [m[1] for m in arg_matches]
    ret = check_c.RETURN.fullmatch(rows[-2][1])
    require(ret is not None, "missing final return", check_c.Unscored)
    decls, bindings, calls, open_call = [], dict.fromkeys(args, "word"), [], None
    for sites, stmt in rows[1:-2]:
        if stmt in ("// entry marker", "// alignment"):
            continue
        if m := ENTER.fullmatch(stmt):
            require(open_call is None and len(sites) == 1 and m[1] == f"{int(m[1], 16):x}", "invalid call entry comment")
            open_call = (sites[0], int(m[1], 16))
        elif m := RESUME.fullmatch(stmt):
            require(open_call is not None and len(sites) == 1 and m[1] == f"{int(m[1], 16):x}", "invalid resume comment")
            calls.append((*open_call, sites[0], int(m[1], 16)))
            open_call = None
        else:
            a = check_c.ASSIGNMENT.fullmatch(stmt)
            require(a is not None, f"unsupported statement: {stmt!r}", check_c.Unscored)
            kind, name = check_c.TYPES[a[1]], a[2]
            require(name not in bindings and check_c.NAMES[kind].fullmatch(name), f"bad binding {name!r}", check_c.Unscored)
            tree = check_c.parse_expression(a[3], bindings)
            require(tree[0] == kind, f"initializer type disagrees with {name!r}", check_c.Unscored)
            decls.append((name, tree))
            bindings[name] = kind
    require(open_call is None and len(calls) == 2, f"expected two paired call/resume comments, got {len(calls)}")
    ret_tree = check_c.parse_expression(ret[1], bindings)
    require(ret_tree[0] == "word", "return expression is not uint32_t", check_c.Unscored)
    check_calls(calls, graph, lines, traces, nodes, rows[-1][0])
    res = check_c.score_program((args, decls, ret_tree), expected, test_vectors() if vectors is None else vectors)
    if res["status"] != "correct":
        return res
    return {**res, "entry": hex(root), "calls": [{"site": hex(s), "target": hex(t), "leave": hex(l), "resume": hex(r)} for s, t, l, r in calls]}


def check_fixture(cli, path, magic, abi):
    target = Path(path).resolve(strict=True)
    with target.open("rb") as handle:
        require(handle.read(len(magic)).startswith(magic), f"{target.name} lacks expected {abi} header")
    explanation = json.loads(run([cli, str(target), "explain", "--json"]))
    return verify(run([cli, str(target), "pseudocode", "--c-like"]), explanation, abi=abi)


class ChainTests(unittest.TestCase):
    GOOD = ["0x1000  // enter sub_1011", "0x1011  uint32_t value1 = (arg1 + 3u);", "0x1014  // resume at 0x1005",
            "0x1005  // enter sub_1018", "0x1018  uint32_t value2 = (value1 * arg2);", "0x101b  // resume at 0x100a",
            "0x100a, 0x100d  return (value2 + 9u);"]

    def sample(self, *, body=None, abi="System V AMD64", partial=None):
        lines = {str(v): {"va": v, "bytes": [0] * n, "owners": [o]} for v, n, o in (
            (4096, 5, 4096), (4101, 5, 4096), (4106, 3, 4096), (4109, 1, 4096),
            (4113, 3, 4113), (4116, 1, 4113), (4120, 3, 4120), (4123, 1, 4120))}
        exp = {"graph": {"root": 4096, "functions": {"4096": [], "4113": [], "4120": []}, "lines": lines, "gaps": {},
                         "blocks": [{"start": s, "last": e, "owners": [o]} for s, e, o in (
                             (4096, 4096, 4096), (4113, 4116, 4113), (4101, 4101, 4096), (4120, 4123, 4120), (4106, 4109, 4096))],
                         "edges": [{"from": s, "to": d, "kind": k} for s, d, k in (
                             (4096, 4113, "Call"), (4096, 4101, "Next"), (4101, 4120, "Call"), (4101, 4106, "Next"))]},
               "traces": {str(k): {"skipped": 0, "steps": [{"source": {"va": v}, "raw": r}]} for k, v, r in (
                   (4096, 4096, {"DirectCall": 4113}), (4113, 4116, "Return"), (4101, 4101, {"DirectCall": 4120}),
                   (4120, 4123, "Return"), (4106, 4109, "Return"))},
               "flow": {"Partial": partial} if partial else {"Ready": {"nodes": [{"start": s} for s in (4096, 4113, 4101, 4120, 4106)]}}}
        if partial:
            return f"Partial analysis    {partial}\nModeled 6 / 8 instructions. Use explain for local effects or structure for the complete bounded listing.\n".encode("ascii"), exp
        head = ["C-like pseudocode    Blocks 5    8 / 8 modeled", f"Possible integer inputs under {abi} (ABI assumption)", "0x1000  uint32_t sub_1000(uint32_t arg1, uint32_t arg2) {"]
        return ("\n".join(head + (self.GOOD if body is None else body) + ["0x100d  }"]) + "\n").encode("ascii"), exp

    def test_positive_baseline_and_negatives(self):
        for abi in ("System V AMD64", "Windows x64"):
            res = verify(*self.sample(abi=abi), abi=abi)
            self.assertEqual((res["status"], len(res["calls"])), ("correct", 2))
        self.assertEqual(verify(*self.sample(partial="requires one direct arithmetic leaf"))["status"], "partial")
        self.assertEqual(verify(*self.sample(body=self.GOOD[:-1] + ["0x100a, 0x100d  return (value2 + 8u);"]))["status"], "incorrect")
        bad_edge = self.sample()
        bad_edge[1]["graph"]["edges"][0]["to"] = None
        for bad in (self.sample(body=self.GOOD[:3] + [self.GOOD[-1]]), self.sample(body=["0x1000  // enter sub_1018"] + self.GOOD[1:]),
                    self.sample(body=self.GOOD[:2] + ["0x1014  // resume at 0x1006"] + self.GOOD[3:]),
                    self.sample(body=[self.GOOD[0], self.GOOD[3], self.GOOD[2], self.GOOD[5], self.GOOD[6]]),
                    self.sample(body=["0x9999  // enter sub_1011"] + self.GOOD[1:]),
                    self.sample(body=self.GOOD[:-1] + ["0x100d  return __import__(arg1);"]),
                    bad_edge, (self.sample()[0], self.sample(partial="baseline")[1]), (b"", self.sample(partial="baseline")[1])):
            with self.assertRaises(ValueError):
                verify(*bad)
        with self.assertRaises(ValueError):
            verify(*self.sample(abi="System V AMD64"), abi="Windows x64")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run built-in unit checks")
    parser.add_argument("args", nargs="*", metavar="CLI ELF_FILE PE_FILE")
    ns = parser.parse_args()
    if ns.self_test:
        if ns.args:
            parser.error("--self-test takes no positional arguments")
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ChainTests)).wasSuccessful() else 1
    if len(ns.args) != 3:
        parser.error("expected CLI ELF_FILE PE_FILE or --self-test")
    cli, report = str(Path(ns.args[0]).resolve(strict=True)), {}
    for name, path, magic, abi in (("elf", ns.args[1], b"\x7fELF", "System V AMD64"), ("pe", ns.args[2], b"MZ", "Windows x64")):
        try:
            report[name] = check_fixture(cli, path, magic, abi)
        except (ValueError, KeyError, TypeError) as error:
            report[name] = {"status": "rejected", "reason": str(error)}
    print(json.dumps(report, indent=2))
    return 0 if all(item["status"] == "correct" for item in report.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
