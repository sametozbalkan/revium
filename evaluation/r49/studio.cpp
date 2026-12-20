#include <cstdint>

namespace {

const std::uint32_t kStudioPalette[16] = {
    0x00112233u, 0x013579BDu, 0x02468ACEu, 0x03579BDFu,
    0x10293847u, 0x1A2B3C4Du, 0x27182818u, 0x31415926u,
    0x42424242u, 0x51627384u, 0x60718293u, 0x778899AAu,
    0x89ABCDEFu, 0x9A8B7C6Du, 0xA55AA55Au, 0xC3D2E1F0u
};

} // namespace

extern "C" {

std::uint32_t studio_gain(std::uint32_t a, std::uint32_t b) {
    std::uint32_t mixed = a ^ (b << 1u);
    return mixed + (7u * b) - 11u;
}

std::uint32_t studio_clamp(std::uint32_t a, std::uint32_t b) {
    std::uint32_t lo = (a < b) ? a : b;
    std::uint32_t hi = (a < b) ? b : a;
    std::uint32_t span = hi - lo;
    if (span > 0x1000u) {
        return lo + 0x1000u;
    }
    return lo + (span >> 1u);
}

std::uint32_t studio_scale(std::uint32_t a, std::uint32_t b) {
    std::uint32_t u = a | 1u;
    std::uint32_t v = b + 0x2468ACE1u;
    std::uint64_t prod = static_cast<std::uint64_t>(u) * static_cast<std::uint64_t>(v);
    std::uint32_t hi = static_cast<std::uint32_t>(prod >> 32u);
    std::uint32_t lo = static_cast<std::uint32_t>(prod);
    return hi ^ (lo >> 16u);
}

std::uint32_t studio_palette(std::uint32_t a, std::uint32_t b) {
    std::uint32_t i0 = a & 15u;
    std::uint32_t i1 = (a ^ b) & 15u;
    return (kStudioPalette[i0] + kStudioPalette[i1]) ^ (b >> 4u);
}

} // extern "C"
