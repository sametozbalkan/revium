"""Inputs selected before viewing compiler or analysis output."""
from itertools import product

WORDS = (0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 30, 31, 32, 33, 63, 64, 65,
         127, 128, 255, 256, 65535, 65536, 0x55555555, 0x7fffffff,
         0x80000000, 0x80000001, 0xaaaaaaaa, 0xfffffffe, 0xffffffff)
VECTORS = tuple(product(WORDS, repeat=2))
