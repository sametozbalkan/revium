/* Owned R4.5 arithmetic controls. Compile for static inspection only. */
#include <stdint.h>

uint32_t preview_series(uint32_t seed, uint32_t n) {
    uint32_t i = 0;
    do {
        seed += i;
        ++i;
    } while (i != n);
    return seed;
}

uint32_t preview_local(uint32_t value) {
    volatile uint32_t local = value;
    return local;
}
