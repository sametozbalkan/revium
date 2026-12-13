/* Independent R3 compiler control. Only compiled for static inspection. */
#include <stdint.h>

uint32_t preview_mix(uint32_t a, uint32_t b) {
    return (a - b) ^ b;
}
