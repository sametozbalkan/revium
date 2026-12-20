MASK32 = 0xFFFFFFFF

_STUDIO_PALETTE = (
    0x00112233, 0x013579BD, 0x02468ACE, 0x03579BDF,
    0x10293847, 0x1A2B3C4D, 0x27182818, 0x31415926,
    0x42424242, 0x51627384, 0x60718293, 0x778899AA,
    0x89ABCDEF, 0x9A8B7C6D, 0xA55AA55A, 0xC3D2E1F0,
)


def _rotl32(value: int, count: int) -> int:
    value &= MASK32
    shift = count & 31
    if shift == 0:
        return value
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def _rotr32(value: int, count: int) -> int:
    value &= MASK32
    shift = count & 31
    if shift == 0:
        return value
    return ((value >> shift) | (value << (32 - shift))) & MASK32


def garden_beds(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    return (3 * a + 5 * b + 17) & MASK32


def garden_prune(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    if a >= b:
        return ((a - b) ^ (b >> 3)) & MASK32
    return ((b - a) + ((a << 2) & MASK32)) & MASK32


def garden_yield(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    if b == 0:
        return ((a ^ 0x5A3C) + 1) & MASK32
    q, r = divmod(a, b)
    return (q + 3 * r) & MASK32


def garden_trellis(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    x = (a + 0x13579BDF) & MASK32
    return (_rotl32(x, b) ^ b) & MASK32


def studio_gain(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    mixed = a ^ ((b << 1) & MASK32)
    return (mixed + 7 * b - 11) & MASK32


def studio_clamp(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    lo = a if a < b else b
    hi = b if a < b else a
    span = (hi - lo) & MASK32
    if span > 0x1000:
        return (lo + 0x1000) & MASK32
    return (lo + (span >> 1)) & MASK32


def studio_scale(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    u = a | 1
    v = (b + 0x2468ACE1) & MASK32
    prod = u * v
    hi = (prod >> 32) & MASK32
    lo = prod & MASK32
    return (hi ^ (lo >> 16)) & MASK32


def studio_palette(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    i0 = a & 15
    i1 = (a ^ b) & 15
    return (((_STUDIO_PALETTE[i0] + _STUDIO_PALETTE[i1]) & MASK32) ^ (b >> 4)) & MASK32


def orbit_drift(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    return (9 * a - 4 * b + 0x29) & MASK32


def orbit_apogee(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    p = (a & 0xFFFF) + (b & 0xFFFF)
    q = (a >> 16) + (b >> 16)
    if p >= q:
        return (((p - q) << 4) ^ a) & MASK32
    return ((q - p) * 3 + b) & MASK32


def orbit_phase(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    steps = (b & 7) + 1
    x = a
    y = b ^ 0x4D2B
    for i in range(steps):
        x = (_rotl32(x, 5) + (y ^ i)) & MASK32
        y = (y * 3 + 1) & MASK32
    return x


def orbit_impulse(a: int, b: int) -> int:
    a &= MASK32
    b &= MASK32
    prod = a * b
    hi = (prod >> 32) & MASK32
    lo = prod & MASK32
    shift = (a ^ b) & 31
    return (_rotr32((hi + 0x2B5D7F13) & MASK32, shift) ^ lo) & MASK32


CASES = {
    "C": (
        ("garden_beds", garden_beds),
        ("garden_prune", garden_prune),
        ("garden_yield", garden_yield),
        ("garden_trellis", garden_trellis),
    ),
    "C++": (
        ("studio_gain", studio_gain),
        ("studio_clamp", studio_clamp),
        ("studio_scale", studio_scale),
        ("studio_palette", studio_palette),
    ),
    "Rust": (
        ("orbit_drift", orbit_drift),
        ("orbit_apogee", orbit_apogee),
        ("orbit_phase", orbit_phase),
        ("orbit_impulse", orbit_impulse),
    ),
}
