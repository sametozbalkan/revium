"""Frozen source-level results, independent of the compiler and Revium."""

from functools import reduce
from itertools import product

WORD = 2**32
MASK = WORD - 1
WORDS = (0, 1, 2, 3, 4, 7, 8, 17, 31, 32, 255, 4095, 4096,
         0x55555555, 0x7fffffff, 0x80000000, 0xaaaaaaaa, MASK - 1, MASK)
VECTORS = tuple(product(WORDS, repeat=2))


def repeated_fee(amount, rounds):
    return reduce(lambda fee, _: (fee // 2) ^ 81, range(rounds % 8), amount)


def rotate_word(value, amount):
    high, low = divmod(value * 2**(amount % 32), WORD)
    return high + low


CASES = {
    "C": (
        ("c_parcel_fee", lambda a, b: (17 + a + 8 * b) % WORD),
        ("c_parcel_band", lambda a, b: 32768 + ((a ^ b) % 4096)),
        ("c_parcel_repeated_fee", repeated_fee),
        ("c_parcel_per_unit", lambda a, b: a // b if b else 0),
    ),
    "C++": (
        ("cpp_meter_delta", lambda a, b: ((a - b) % WORD) ^ 2155905152),
        ("cpp_meter_scale", lambda a, b: (29 + a * b) % 2**24),
        ("cpp_meter_cap", min),
        ("cpp_meter_roll", rotate_word),
    ),
    "Rust": (
        ("rust_grid_axis", lambda a, b: (41 + 4 * a + b) % WORD),
        ("rust_grid_mix", lambda a, b: MASK - (43 * (a ^ b) % WORD)),
        ("rust_grid_choice", lambda a, b: (13, 53, 37, 89)[(a + b) % 4]),
        ("rust_grid_product_tile", lambda a, b: (a * b) // WORD),
    ),
}
