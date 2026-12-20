#include <stdint.h>

uint32_t c_parcel_fee(uint32_t weight, uint32_t units) {
    return weight + (units << 3) + 17u;
}

uint32_t c_parcel_band(uint32_t sample, uint32_t calibration) {
    return ((sample ^ calibration) & 0xfffu) | 0x8000u;
}

uint32_t c_parcel_repeated_fee(uint32_t amount, uint32_t rounds) {
    rounds &= 7u;
    while (rounds != 0u) {
        amount = (amount >> 1) ^ 0x51u;
        --rounds;
    }
    return amount;
}

uint32_t c_parcel_per_unit(uint32_t weight, uint32_t units) {
    return units == 0u ? 0u : weight / units;
}
