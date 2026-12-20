#include <cstdint>

namespace {
struct MeterReading {
    std::uint32_t ticks;

    std::uint32_t scale(std::uint32_t multiplier) const {
        return ticks * multiplier + 29u;
    }
};
}

extern "C" std::uint32_t cpp_meter_delta(std::uint32_t current, std::uint32_t previous) {
    return (current - previous) ^ 0x80808080u;
}

extern "C" std::uint32_t cpp_meter_scale(std::uint32_t ticks, std::uint32_t multiplier) {
    return MeterReading{ticks}.scale(multiplier) & 0xffffffu;
}

extern "C" std::uint32_t cpp_meter_cap(std::uint32_t reading, std::uint32_t limit) {
    return reading < limit ? reading : limit;
}

extern "C" std::uint32_t cpp_meter_roll(std::uint32_t reading, std::uint32_t amount) {
    const auto shift = amount & 31u;
    return (reading << shift) | (reading >> ((32u - shift) & 31u));
}
