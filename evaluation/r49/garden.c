#include <stdint.h>

uint32_t garden_beds(uint32_t a, uint32_t b) {
    return (3u * a) + (5u * b) + 17u;
}

uint32_t garden_prune(uint32_t a, uint32_t b) {
    if (a >= b) {
        return (a - b) ^ (b >> 3u);
    }
    return (b - a) + (a << 2u);
}

uint32_t garden_yield(uint32_t a, uint32_t b) {
    if (b == 0u) {
        return (a ^ 0x5A3Cu) + 1u;
    }
    uint32_t q = a / b;
    uint32_t r = a % b;
    return q + (3u * r);
}

uint32_t garden_trellis(uint32_t a, uint32_t b) {
    uint32_t s = b & 31u;
    uint32_t x = a + 0x13579BDFu;
    uint32_t rot = (s == 0u) ? x : ((x << s) | (x >> (32u - s)));
    return rot ^ b;
}
