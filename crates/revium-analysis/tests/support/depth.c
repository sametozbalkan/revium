/* Owned arithmetic controls for static compiler comparisons. */
#include <stdint.h>

__attribute__((noinline,visibility("hidden")))
uint32_t factor(uint32_t a, uint32_t b) {
    return (a * b) ^ 85u;
}

uint32_t adjusted(uint32_t a, uint32_t b) {
    return factor(a + 3u, b) + 9u;
}

struct pair { uint32_t left, right; };

uint32_t combine(const volatile struct pair *values) {
    uint32_t left = values->left;
    uint32_t right = values->right;
    return (left & right) ^ 21u;
}

uint32_t grid(uint32_t rows, uint32_t columns) {
    uint32_t total = 0;
    do {
        uint32_t i = columns;
        do {
            total ^= i;
            total += rows;
        } while (--i);
    } while (--rows);
    return total;
}
