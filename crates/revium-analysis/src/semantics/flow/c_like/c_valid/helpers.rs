//! Minimal UB-free `static inline` C99 runtime helper definitions.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Helper {
    ReadLe8,
    ReadLe16,
    ReadLe32,
    ReadLe64,
    StoreLe8,
    StoreLe16,
    StoreLe32,
    StoreLe64,
    ReadF32,
    ReadF64,
    StoreF32,
    StoreF64,
    StackReloadU8,
    StackReloadI8,
    StackReloadU16,
    StackReloadI16,
    StackReloadU32,
    StackReloadU64,
    StackReloadF32,
    StackReloadF64,
    SignExtendI8,
    SignExtendI16,
    SignExtendI32,
    SignExtendI64,
    SignExtendI64FromI8,
    SignExtendI64FromI16,
    SignExtendI64FromI32,
    SignExtendI64FromI64,
    RotateLeft32,
    RotateRight32,
    RotateLeft64,
    RotateRight64,
    Sar32,
    Sar64,
    MulWide32,
    Upper32,
    Div32,
    Div64,
    MulOverflow64,
    Select32,
    Select64,
    Cvttsd2si32,
    Cvttsd2si64,
    Cvttss2si32,
    Cvttss2si64,
    IsUnordered,
    IsOrdered,
    ZeroInit16,
    ReadStackCanary,
    SubStackCanary,
    XorStackCanary,
    PushArg,
    Trap,
}

impl Helper {
    pub(super) fn name(self) -> &'static str {
        use Helper::*;
        match self {
            ReadLe8 => "read_le8",
            ReadLe16 => "read_le16",
            ReadLe32 => "read_le32",
            ReadLe64 => "read_le64",
            StoreLe8 => "store_le8",
            StoreLe16 => "store_le16",
            StoreLe32 => "store_le32",
            StoreLe64 => "store_le64",
            ReadF32 => "read_f32",
            ReadF64 => "read_f64",
            StoreF32 => "store_f32",
            StoreF64 => "store_f64",
            StackReloadU8 => "stack_reload_u8",
            StackReloadI8 => "stack_reload_i8",
            StackReloadU16 => "stack_reload_u16",
            StackReloadI16 => "stack_reload_i16",
            StackReloadU32 => "stack_reload_u32",
            StackReloadU64 => "stack_reload_u64",
            StackReloadF32 => "stack_reload_f32",
            StackReloadF64 => "stack_reload_f64",
            SignExtendI8 => "sign_extend_i8",
            SignExtendI16 => "sign_extend_i16",
            SignExtendI32 => "sign_extend_i32",
            SignExtendI64 => "sign_extend_i64",
            SignExtendI64FromI8 => "sign_extend_i64_from_i8",
            SignExtendI64FromI16 => "sign_extend_i64_from_i16",
            SignExtendI64FromI32 => "sign_extend_i64_from_i32",
            SignExtendI64FromI64 => "sign_extend_i64_from_i64",
            RotateLeft32 => "rotate_left32",
            RotateRight32 => "rotate_right32",
            RotateLeft64 => "rotate_left64",
            RotateRight64 => "rotate_right64",
            Sar32 => "sar32",
            Sar64 => "sar64",
            MulWide32 => "mul_wide32",
            Upper32 => "upper32",
            Div32 => "div32",
            Div64 => "div64",
            MulOverflow64 => "mul_overflow64",
            Select32 => "select32",
            Select64 => "select64",
            Cvttsd2si32 => "cvttsd2si32",
            Cvttsd2si64 => "cvttsd2si64",
            Cvttss2si32 => "cvttss2si32",
            Cvttss2si64 => "cvttss2si64",
            IsUnordered => "is_unordered",
            IsOrdered => "is_ordered",
            ZeroInit16 => "zero_init16",
            ReadStackCanary => "read_stack_canary",
            SubStackCanary => "sub_stack_canary",
            XorStackCanary => "xor_stack_canary",
            PushArg => "push_arg",
            Trap => "revium_trap",
        }
    }

    pub(super) fn definition(self) -> &'static str {
        use Helper::*;
        match self {
            ReadLe8 => {
                "static inline uint32_t read_le8(uintptr_t addr) { uint8_t v = 0u; memcpy(&v, (const void *)addr, 1u); return (uint32_t)v; }"
            }
            ReadLe16 => {
                "static inline uint32_t read_le16(uintptr_t addr) { uint16_t v = 0u; memcpy(&v, (const void *)addr, 2u); return (uint32_t)v; }"
            }
            ReadLe32 => {
                "static inline uint32_t read_le32(uintptr_t addr) { uint32_t v = 0u; memcpy(&v, (const void *)addr, 4u); return v; }"
            }
            ReadLe64 => {
                "static inline uint64_t read_le64(uintptr_t addr) { uint64_t v = 0ull; memcpy(&v, (const void *)addr, 8u); return v; }"
            }
            StoreLe8 => {
                "static inline uint32_t store_le8(uintptr_t addr, uint32_t val) { uint8_t b = (uint8_t)val; memcpy((void *)addr, &b, 1u); return val; }"
            }
            StoreLe16 => {
                "static inline uint32_t store_le16(uintptr_t addr, uint32_t val) { uint16_t b = (uint16_t)val; memcpy((void *)addr, &b, 2u); return val; }"
            }
            StoreLe32 => {
                "static inline uint32_t store_le32(uintptr_t addr, uint32_t val) { memcpy((void *)addr, &val, 4u); return val; }"
            }
            StoreLe64 => {
                "static inline uint64_t store_le64(uintptr_t addr, uint64_t val) { memcpy((void *)addr, &val, 8u); return val; }"
            }
            ReadF32 => {
                "static inline float read_f32(uintptr_t addr) { float v = 0.0f; memcpy(&v, (const void *)addr, 4u); return v; }"
            }
            ReadF64 => {
                "static inline double read_f64(uintptr_t addr) { double v = 0.0; memcpy(&v, (const void *)addr, 8u); return v; }"
            }
            StoreF32 => {
                "static inline float store_f32(uintptr_t addr, float val) { memcpy((void *)addr, &val, 4u); return val; }"
            }
            StoreF64 => {
                "static inline double store_f64(uintptr_t addr, double val) { memcpy((void *)addr, &val, 8u); return val; }"
            }
            StackReloadU8 => {
                "static inline uint32_t stack_reload_u8(uintptr_t addr) { uint8_t v = 0u; memcpy(&v, (const void *)addr, 1u); return (uint32_t)v; }"
            }
            StackReloadI8 => {
                "static inline uint32_t stack_reload_i8(uintptr_t addr) { uint8_t v = 0u; memcpy(&v, (const void *)addr, 1u); return (uint32_t)(int32_t)(int8_t)v; }"
            }
            StackReloadU16 => {
                "static inline uint32_t stack_reload_u16(uintptr_t addr) { uint16_t v = 0u; memcpy(&v, (const void *)addr, 2u); return (uint32_t)v; }"
            }
            StackReloadI16 => {
                "static inline uint32_t stack_reload_i16(uintptr_t addr) { uint16_t v = 0u; memcpy(&v, (const void *)addr, 2u); return (uint32_t)(int32_t)(int16_t)v; }"
            }
            StackReloadU32 => {
                "static inline uint32_t stack_reload_u32(uintptr_t addr) { uint32_t v = 0u; memcpy(&v, (const void *)addr, 4u); return v; }"
            }
            StackReloadU64 => {
                "static inline uint64_t stack_reload_u64(uintptr_t addr) { uint64_t v = 0ull; memcpy(&v, (const void *)addr, 8u); return v; }"
            }
            StackReloadF32 => {
                "static inline float stack_reload_f32(uintptr_t addr) { float v = 0.0f; memcpy(&v, (const void *)addr, 4u); return v; }"
            }
            StackReloadF64 => {
                "static inline double stack_reload_f64(uintptr_t addr) { double v = 0.0; memcpy(&v, (const void *)addr, 8u); return v; }"
            }
            SignExtendI8 => {
                "static inline uint32_t sign_extend_i8(uint32_t x) { return (uint32_t)(int32_t)(int8_t)(uint8_t)x; }"
            }
            SignExtendI16 => {
                "static inline uint32_t sign_extend_i16(uint32_t x) { return (uint32_t)(int32_t)(int16_t)(uint16_t)x; }"
            }
            SignExtendI32 => "static inline uint32_t sign_extend_i32(uint32_t x) { return x; }",
            SignExtendI64 => {
                "static inline uint64_t sign_extend_i64(uint32_t x) { return (uint64_t)(int64_t)(int32_t)x; }"
            }
            SignExtendI64FromI8 => {
                "static inline uint64_t sign_extend_i64_from_i8(uint32_t x) { return (uint64_t)(int64_t)(int8_t)(uint8_t)x; }"
            }
            SignExtendI64FromI16 => {
                "static inline uint64_t sign_extend_i64_from_i16(uint32_t x) { return (uint64_t)(int64_t)(int16_t)(uint16_t)x; }"
            }
            SignExtendI64FromI32 => {
                "static inline uint64_t sign_extend_i64_from_i32(uint32_t x) { return (uint64_t)(int64_t)(int32_t)x; }"
            }
            SignExtendI64FromI64 => {
                "static inline uint64_t sign_extend_i64_from_i64(uint64_t x) { return x; }"
            }
            RotateLeft32 => {
                "static inline uint32_t rotate_left32(uint32_t x, uint32_t n) { n &= 31u; return n ? ((x << n) | (x >> (32u - n))) : x; }"
            }
            RotateRight32 => {
                "static inline uint32_t rotate_right32(uint32_t x, uint32_t n) { n &= 31u; return n ? ((x >> n) | (x << (32u - n))) : x; }"
            }
            RotateLeft64 => {
                "static inline uint64_t rotate_left64(uint64_t x, uint32_t n) { n &= 63u; return n ? ((x << n) | (x >> (64u - n))) : x; }"
            }
            RotateRight64 => {
                "static inline uint64_t rotate_right64(uint64_t x, uint32_t n) { n &= 63u; return n ? ((x >> n) | (x << (64u - n))) : x; }"
            }
            Sar32 => {
                "static inline uint32_t sar32(uint32_t x, uint32_t n) { n &= 31u; if (n == 0u) return x; uint32_t sign = (x & 0x80000000u) ? (~0u << (32u - n)) : 0u; return (x >> n) | sign; }"
            }
            Sar64 => {
                "static inline uint64_t sar64(uint64_t x, uint32_t n) { n &= 63u; if (n == 0u) return x; uint64_t sign = (x & 0x8000000000000000ull) ? (~0ull << (64u - n)) : 0ull; return (x >> n) | sign; }"
            }
            MulWide32 => {
                "static inline uint64_t mul_wide32(uint32_t x, uint32_t y) { return (uint64_t)x * (uint64_t)y; }"
            }
            Upper32 => {
                "static inline uint32_t upper32(uint64_t x) { return (uint32_t)(x >> 32u); }"
            }
            Div32 => {
                "static inline uint32_t div32(uint32_t lo, uint32_t hi, uint32_t d) { uint64_t num = ((uint64_t)hi << 32u) | (uint64_t)lo; return (d == 0u) ? 0u : (uint32_t)(num / (uint64_t)d); }"
            }
            Div64 => {
                "static inline uint64_t div64(uint64_t hi, uint64_t lo, uint64_t d) { if (d == 0ull) return 0ull; if (hi == 0ull) return lo / d; uint64_t q = 0ull, r = hi; for (int i = 63; i >= 0; --i) { uint64_t carry = (r >> 63u); r = (r << 1u) | ((lo >> (unsigned)i) & 1ull); if (carry || r >= d) { r -= d; q |= (1ull << (unsigned)i); } } return q; }"
            }
            MulOverflow64 => {
                "static inline bool mul_overflow64(uint64_t a, uint64_t b) { return (a != 0ull) && (b > (UINT64_MAX / a)); }"
            }
            Select32 => {
                "static inline uint32_t select32(bool c, uint32_t x, uint32_t y) { return c ? x : y; }"
            }
            Select64 => {
                "static inline uint64_t select64(bool c, uint64_t x, uint64_t y) { return c ? x : y; }"
            }
            Cvttsd2si32 => {
                "static inline uint32_t cvttsd2si32(double x) { if (isnan(x) || isinf(x) || x >= 2147483648.0 || x < -2147483648.0) return 0x80000000u; return (uint32_t)(int32_t)x; }"
            }
            Cvttsd2si64 => {
                "static inline uint64_t cvttsd2si64(double x) { if (isnan(x) || isinf(x) || x >= 9223372036854775808.0 || x < -9223372036854775808.0) return 0x8000000000000000ull; return (uint64_t)(int64_t)x; }"
            }
            Cvttss2si32 => {
                "static inline uint32_t cvttss2si32(float x) { double d = (double)x; if (isnan(d) || isinf(d) || d >= 2147483648.0 || d < -2147483648.0) return 0x80000000u; return (uint32_t)(int32_t)d; }"
            }
            Cvttss2si64 => {
                "static inline uint64_t cvttss2si64(float x) { double d = (double)x; if (isnan(d) || isinf(d) || d >= 9223372036854775808.0 || d < -9223372036854775808.0) return 0x8000000000000000ull; return (uint64_t)(int64_t)d; }"
            }
            IsUnordered => {
                "static inline bool is_unordered(double a, double b) { return isunordered(a, b) != 0; }"
            }
            IsOrdered => {
                "static inline bool is_ordered(double a, double b) { return !isunordered(a, b); }"
            }
            ZeroInit16 => {
                "static inline void zero_init16(uintptr_t addr) { memset((void *)addr, 0, 16u); }"
            }
            ReadStackCanary => {
                "extern uint64_t revium_read_stack_canary(void);\nstatic inline uint64_t read_stack_canary(void) { return revium_read_stack_canary(); }"
            }
            SubStackCanary => {
                "extern uint64_t revium_read_stack_canary(void);\nstatic inline uint64_t sub_stack_canary(uint64_t v) { return v - revium_read_stack_canary(); }"
            }
            XorStackCanary => {
                "extern uint64_t revium_read_stack_canary(void);\nstatic inline uint64_t xor_stack_canary(uint64_t v) { return v ^ revium_read_stack_canary(); }"
            }
            PushArg => "static inline void push_arg(uint64_t v) { (void)v; }",
            Trap => "extern void revium_trap(void);",
        }
    }

    pub(super) fn needs_string_h(self) -> bool {
        use Helper::*;
        matches!(
            self,
            ReadLe8
                | ReadLe16
                | ReadLe32
                | ReadLe64
                | StoreLe8
                | StoreLe16
                | StoreLe32
                | StoreLe64
                | ReadF32
                | ReadF64
                | StoreF32
                | StoreF64
                | StackReloadU8
                | StackReloadI8
                | StackReloadU16
                | StackReloadI16
                | StackReloadU32
                | StackReloadU64
                | StackReloadF32
                | StackReloadF64
                | ZeroInit16
        )
    }

    pub(super) fn needs_stdbool_h(self) -> bool {
        use Helper::*;
        matches!(
            self,
            MulOverflow64 | Select32 | Select64 | IsUnordered | IsOrdered
        )
    }

    pub(super) fn needs_math_h(self) -> bool {
        use Helper::*;
        matches!(
            self,
            Cvttsd2si32 | Cvttsd2si64 | Cvttss2si32 | Cvttss2si64 | IsUnordered | IsOrdered
        )
    }
}
