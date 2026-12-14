/* Static compiler controls. Never execute the compiled inputs. */
#include <stdint.h>

uint32_t affine(uint32_t value, uint32_t bias) {
    return value * 37u + bias;
}

uint32_t countdown(uint32_t value, uint32_t count) {
    while (count) {
        value = value * 37u + count;
        --count;
    }
    return value;
}
