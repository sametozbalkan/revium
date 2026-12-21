"""Bounded independent interpreter of a closed arithmetic SSA subset."""
import operator

WORD = 2**32
MASK = WORD - 1
BINARY = {
    "Add32": operator.add, "Sub32": operator.sub, "Multiply32": operator.mul,
    "Xor32": operator.xor, "And32": operator.and_, "Or32": operator.or_,
    "Equal32": operator.eq, "UnsignedLe32": operator.le, "UnsignedLt32": operator.lt,
}
IMMEDIATE = {
    "AddImmediate": operator.add, "SubImmediate": operator.sub, "Multiply": operator.mul,
    "AndImmediate": operator.and_, "AndWord32": operator.and_, "OrImmediate": operator.or_,
    "XorImmediate": operator.xor, "EqualImmediate": operator.eq,
    "ShiftLeft": operator.lshift, "ShiftRight": operator.rshift,
}


class Unscored(ValueError):
    pass


def tag(item):
    if not isinstance(item, dict) or len(item) != 1:
        raise ValueError("expected one tagged value")
    return next(iter(item.items()))


def expression(expr, read):
    op, args = tag(expr)
    if op in ("Constant32", "Address64"):
        return args
    if op in ("Copy32", "Not32", "Neg32", "IsZero", "Upper32"):
        x = read(args)
        return {"Copy32": x, "Not32": ~x, "Neg32": -x,
                "IsZero": x == 0, "Upper32": x // WORD}[op]
    if op == "Xor32" and args[0] == args[1]:
        return 0
    if op in BINARY:
        return BINARY[op](read(args[0]), read(args[1]))
    if op in IMMEDIATE:
        x, n = args
        if op.startswith("Shift") and not 0 <= n < 32:
            raise ValueError("shift outside word")
        return IMMEDIATE[op](read(x), n)
    if op == "ByteLogic32":
        x, keep, toggle = args
        return (read(x) & keep) ^ toggle
    if op == "ScaledAdd":
        x, y, scale, offset = args
        return read(x) + scale * read(y) + offset
    if op == "Test32":
        return read(args[0]) & read(args[1]) == 0
    if op == "MaskedZero":
        return read(args[0]) & args[1] == 0
    if op == "SelectBelow32":
        a, b, x, y = map(read, args)
        return x if a < b else y
    if op == "UnsignedLtImmediate":
        return read(args[0]) < args[1]
    if op in ("SignedLt32", "SignedLe32"):
        a, b = (v - WORD if v >= WORD // 2 else v for v in map(read, args))
        return a < b if op == "SignedLt32" else a <= b
    if op == "Select32":
        test, yes, no = map(read, args)
        return yes if test else no
    if op == "CopyWide":
        return read(args)
    if op == "SignExtend":
        modulus = {"Byte": 256, "Half": 65536}[args[1]]
        return (read(args[0]) + modulus // 2) % modulus - modulus // 2
    if op == "InsertLow":
        modulus = {"Byte": 256, "Half": 65536}[args[2]]
        return read(args[0]) // modulus * modulus + read(args[1]) % modulus
    if op == "ZeroExtend":
        return read(args[0]) % {"Byte": 256, "Half": 65536}[args[1]]
    if op == "RotateImmediate":
        x, n = read(args[0]), args[1]
        if not 0 <= n < 32:
            raise ValueError("invalid normalized rotate")
        return ((x << n) | (x >> (32 - n))) % (1 << 32)
    if op in ("RotateLeft32", "RotateRight32"):
        x, count = map(read, args)
        count = (count if op == "RotateLeft32" else -count) % 32
        high, low = divmod(x * 2**count, WORD)
        return low + high
    if op == "Product64":
        return read(args[0]) * read(args[1])
    if op == "Borrow32":
        diff, x, y = map(read, args)
        if diff != (x - y) % WORD:
            raise ValueError("borrow does not follow subtraction")
        return x < y
    if op == "ScaledRemainder32":
        quotient, x, divisor = map(read, args[:3])
        if not divisor or quotient != x // divisor or args[3] not in (2, 3, 5, 9):
            raise ValueError("unproven remainder")
        return (x % divisor) * args[3]
    if op == "Quotient32":
        x, high, y = map(read, args)
        if high != 0:
            raise ValueError("dividend exceeds guarded subset")
        if not y:
            raise ValueError("division by zero reached")
        return x // y
    if op == "TableWord":
        index = read(args["index"])
        if not (0 <= index < 16 and len(args["words"]) == 16 and args["span"]["len"] == 64
                and read(args["base"]) == args["span"]["va"]):
            raise ValueError("unproven word table access")
        extra = read(args["add"]) if args["add"] is not None else 0
        return args["words"][index] + extra
    if op == "TableByte":
        index = read(args["index"])
        if index >= len(args["bytes"]) or read(args["base"]) != args["span"]["va"]:
            raise ValueError("unproven table access")
        return args["bytes"][index]
    raise Unscored(f"unknown expression {op}")


def evaluate(nodes, root, a, b):
    values = {}
    inputs = {7: a, 6: b}

    def incoming(use):
        kind, index = tag(use)
        if kind == "Input":
            return inputs.get(index)
        if kind == "Def":
            return values[index]
        raise ValueError("invalid operand")

    def read(use):
        # An unused merge may carry an unknown register. Never invent
        # a value for it if an expression or exit actually reads it.
        result = incoming(use)
        if result is None:
            raise Unscored(f"unknown input {use}")
        return result

    prev, current = None, root
    for _ in range(128):
        block = nodes[current]
        # Read all old values before updating any destination on this edge.
        values.update({p["output"]["id"]: incoming(p["incoming"][str(prev)])
                       for p in block["phis"]})
        for assignment in block["body"]:
            out = assignment["output"]
            value = expression(assignment["expr"], read)
            if out["ty"] == "Word32":
                value %= WORD
            elif out["ty"] == "Bool":
                if type(value) is not bool:
                    raise ValueError("non-boolean predicate")
            elif out["ty"] not in ("Address64", "Wide64") or not 0 <= value < 2**64:
                raise Unscored("unsupported output type")
            values[out["id"]] = value
        kind, exit_op = tag(block["exit"])
        if kind == "Return" and exit_op is not None:
            return read(exit_op) & MASK
        prev = current
        if kind == "Next":
            current = exit_op
        elif kind == "If":
            current = exit_op["yes" if read(exit_op["condition"]) else "no"]
        else:
            raise Unscored("unknown exit or no result")
    raise Unscored("block visit budget exceeded")


def score(report, address, expected, vectors):
    if report["graph"]["root"] != address:
        raise ValueError("unexpected entry address")
    kind, flow = tag(report["flow"])
    if kind == "Partial" and isinstance(flow, str):
        return {"status": "unsupported", "reason": flow}
    if kind != "Ready" or not vectors:
        raise ValueError("invalid measurement")
    nodes = {n["start"]: n for n in flow["nodes"]}
    if len(nodes) != len(flow["nodes"]) or address not in nodes or len(nodes) > 128:
        raise ValueError("invalid control graph")
    if flow.get("call") is not None:
        return {"status": "unscored", "reason": "interprocedural flow"}
    try:
        for a, b in vectors:
            reference = expected(a, b)
            if type(reference) is not int or not 0 <= reference < WORD:
                raise ValueError("source oracle outside unsigned word")
            actual = evaluate(nodes, address, a, b)
            if actual != reference:
                return {"status": "incorrect", "inputs": [a, b],
                        "expected": reference, "actual": actual}
    except Unscored as error:
        return {"status": "unscored", "reason": str(error)}
    return {"status": "correct", "vectors": len(vectors)}
