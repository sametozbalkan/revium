//! Self-contained, syntactically valid C99 emission over a verified `Flow::Ready` `Program`.
//!
//! Emits minimal standard headers, strictly used UB-free `static inline` helpers,
//! `static const char[]` read-only strings, `extern` globals/callees, positional ABI
//! parameter lists (filling skipped intermediate slots), hoisted function-scope
//! locals (eliminating C99 §6.8.1 label-before-declaration and cross-scope errors),
//! and deterministic parallel-copy lowering for SSA phis.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CValidCallee {
    pub name: String,
    pub va: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CValidOutput {
    pub signature: String,
    pub source: String,
    pub rows: Vec<SourceRow>,
    pub helpers: Vec<String>,
    pub callees: Vec<CValidCallee>,
    pub is_reconstruction: bool,
    pub forwarded_tail_call: bool,
    pub return_evidence: ReturnEvidence,
    pub call_evidence: Vec<CallEvidence>,
    pub synthetic_decls: Vec<CValidSyntheticDecl>,
    pub assumptions: Vec<String>,
}

impl Program {
    pub fn c_valid(&self, pe: bool) -> Result<CValidOutput> {
        self.c_valid_with_overlay(pe, &AnalystOverlay::default())
    }

    pub fn c_valid_with_overlay(&self, pe: bool, overlay: &AnalystOverlay) -> Result<CValidOutput> {
        self.validate()?;
        let mut emitter = Emitter::new(self, pe, overlay);
        emitter.emit(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Helper {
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
    fn name(self) -> &'static str {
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

    fn definition(self) -> &'static str {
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

    fn needs_string_h(self) -> bool {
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

    fn needs_stdbool_h(self) -> bool {
        use Helper::*;
        matches!(
            self,
            MulOverflow64 | Select32 | Select64 | IsUnordered | IsOrdered
        )
    }

    fn needs_math_h(self) -> bool {
        use Helper::*;
        matches!(
            self,
            Cvttsd2si32 | Cvttsd2si64 | Cvttss2si32 | Cvttss2si64 | IsUnordered | IsOrdered
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CType {
    Void,
    Bool,
    U32,
    U64,
    Uptr,
    F32,
    F64,
}

impl CType {
    fn from_ir(t: Type) -> Self {
        match t {
            Type::Word32 => Self::U32,
            Type::Wide64 => Self::U64,
            Type::Address64 => Self::Uptr,
            Type::Bool => Self::Bool,
            Type::Float32 => Self::F32,
            Type::Float64 => Self::F64,
        }
    }

    fn c_name(self) -> &'static str {
        match self {
            Self::Void => "void",
            Self::Bool => "bool",
            Self::U32 => "uint32_t",
            Self::U64 => "uint64_t",
            Self::Uptr => "uintptr_t",
            Self::F32 => "float",
            Self::F64 => "double",
        }
    }

    fn zero_lit(self) -> &'static str {
        match self {
            Self::Void => "0u",
            Self::Bool => "false",
            Self::U32 => "0u",
            Self::U64 => "0ull",
            Self::Uptr => "(uintptr_t)0",
            Self::F32 => "0.0f",
            Self::F64 => "0.0",
        }
    }

    fn cast_expr(self, expr: &str, from: CType) -> String {
        if self == from {
            return expr.to_owned();
        }
        match (self, from) {
            (Self::Bool, Self::F32 | Self::F64) => format!("(({expr}) != 0.0)"),
            (Self::Bool, _) => format!("(({expr}) != 0)"),
            (Self::U32, Self::F32 | Self::F64) => format!("(uint32_t)({expr})"),
            (Self::U64, Self::F32 | Self::F64) => format!("(uint64_t)({expr})"),
            (Self::Uptr, Self::U32) => format!("(uintptr_t)({expr})"),
            (Self::Uptr, Self::U64) => format!("(uintptr_t)({expr})"),
            (Self::U32, Self::Uptr) => format!("(uint32_t)({expr})"),
            (Self::U64, Self::Uptr) => format!("(uint64_t)({expr})"),
            _ => format!("({})({expr})", self.c_name()),
        }
    }

    fn unify(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::Void, x) | (x, Self::Void) => x,
            (Self::F64, _) | (_, Self::F64) => Self::F64,
            (Self::F32, _) | (_, Self::F32) => Self::F64,
            (Self::U64, _) | (_, Self::U64) => Self::U64,
            (Self::Uptr, _) | (_, Self::Uptr) => Self::U64,
            (Self::U32, _) | (_, Self::U32) => Self::U32,
            (Self::Bool, Self::Bool) => Self::Bool,
        }
    }
}

#[derive(Clone)]
struct ParamSpec {
    name: String,
    c_ty: CType,
    decl_ty: String,
    overlay_comment: Option<String>,
    used: bool,
}

#[derive(Clone)]
struct CalleeSpec {
    va: u64,
    name: String,
    original_name: Option<String>,
    provenance: crate::semantics::ir::CallProvenance,
    tail: bool,
    ret_ty: CType,
    params: Vec<CType>,
    noreturn: bool,
}

#[derive(Clone)]
enum StaticTable {
    Bytes(Vec<u8>),
    Words(Vec<u32>),
}

const MAX_C_VALID_STACK_BYTES: i64 = 65_536;

struct Emitter<'a> {
    pe: bool,
    overlay: &'a AnalystOverlay,
    plan: Plan,
    root_va: u64,
    fn_name: String,
    ret_ty: CType,
    params: Vec<ParamSpec>,
    param_by_slot: Map<u8, usize>,
    var_names: Map<usize, String>,
    var_types: Map<usize, CType>,
    var_decl_tys: Map<usize, String>,
    var_comments: Map<usize, String>,
    call_evidence_by_site: Map<u64, CallEvidence>,
    return_evidence: ReturnEvidence,
    call_evidence: Vec<CallEvidence>,
    used_defs: Set<usize>,
    read_defs: Set<usize>,
    live_phis: Set<usize>,
    phi_temps: Map<usize, String>,
    used_phi_temps: Set<usize>,
    helpers: Set<Helper>,
    needs_stdbool: bool,
    needs_stddef: bool,
    needs_string: bool,
    needs_math: bool,
    ro_strings_used: Map<u64, String>,
    globals: Map<u64, CType>,
    static_tables: Map<u64, StaticTable>,
    callees: Map<u64, CalleeSpec>,
    callee_name_by_va: Map<u64, String>,
    self_recursive_va: Option<u64>,
    has_stack_ops: bool,
    has_stack_escape_or_barrier: bool,
    stack_min_off: i64,
    stack_max_off: i64,
    label_targets: Set<u64>,
    rows: Vec<SourceRow>,
    covered_vas: Set<u64>,
}

fn abi_int_slots(pe: bool) -> &'static [u8] {
    if pe {
        // rcx, rdx, r8, r9
        &[1, 2, 8, 9]
    } else {
        // rdi, rsi, rdx, rcx, r8, r9
        &[7, 6, 2, 1, 8, 9]
    }
}

fn abi_fp_count(pe: bool) -> usize {
    if pe { 4 } else { 8 }
}

fn default_var_name(b: Binding) -> String {
    let prefix = match b.ty {
        Type::Bool => "test",
        Type::Wide64 => "wide",
        Type::Address64 => "address",
        Type::Float32 | Type::Float64 => "fp",
        Type::Word32 if b.slot.0 > 16 => "saved",
        Type::Word32 => "value",
    };
    format!("{prefix}{}", b.id)
}

fn sanitize_c_comment(s: &str) -> String {
    s.replace("*/", "* /").replace(['\n', '\r'], " ")
}

fn alloc_unique(base: &str, used: &mut Set<String>) -> String {
    let clean = overlay::sanitize_c99_ident(base, "id_0");
    let mut candidate = clean.clone();
    let mut suffix = 2usize;
    while used.contains(&candidate) {
        candidate = format!("{clean}_{suffix}");
        suffix += 1;
    }
    used.insert(candidate.clone());
    candidate
}

fn c99_escape_bytes(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b'?' if i > 0 && bytes[i - 1] == b'?' => out.push_str("\\?"),
            0x20..=0x7e => out.push(b as char),
            other => {
                // Use 3-digit octal so following hex digits never merge (C99 §6.4.4.4).
                out.push_str(&format!("\\{other:03o}"));
            }
        }
    }
    out.push('"');
    out
}

fn fmt_offset(base: &str, offset: i64) -> String {
    if offset == 0 {
        base.to_owned()
    } else if offset > 0 {
        format!("({base} + {offset:#x}u)")
    } else {
        format!("({base} - {:#x}u)", offset.unsigned_abs())
    }
}

fn fmt_idx_addr(base: &str, index: &str, scale: u8, disp: i32) -> String {
    let idx = if scale == 1 {
        format!("(uint64_t)({index})")
    } else {
        format!("((uint64_t)({index}) * {scale}ull)")
    };
    let core = format!("({base} + {idx})");
    fmt_offset(&core, i64::from(disp))
}

fn rmw_sym(op: crate::semantics::MemRmwOp) -> &'static str {
    use crate::semantics::MemRmwOp::*;
    match op {
        Add => "+",
        Sub => "-",
        Xor => "^",
        And => "&",
        Or => "|",
        Shr => ">>",
    }
}

fn fmt_rmw_rhs(op: crate::semantics::MemRmwOp, bits: u8, rhs_expr: &str) -> String {
    if op == crate::semantics::MemRmwOp::Shr {
        let mask = if bits == 64 { 63u32 } else { 31u32 };
        format!("(({rhs_expr}) & {mask}u)")
    } else {
        rhs_expr.to_owned()
    }
}

fn fmt_s32(bits: u32) -> String {
    let v = bits as i32;
    if v == i32::MIN {
        "(-2147483647 - 1)".to_owned()
    } else {
        format!("{v}")
    }
}

fn fmt_s64(bits: u64) -> String {
    let v = bits as i64;
    if v == i64::MIN {
        "(-9223372036854775807LL - 1)".to_owned()
    } else {
        format!("{v}LL")
    }
}

/// Strictly check whether an analyst scalar C99 type is bit-width- and
/// kind-compatible with the inferred IR `CType` so overlay decisions never
/// break GCC `-std=c99` compilation or truncate/introduce signed UB (M10).
fn is_compatible_c99_overlay_type(ov_ty: &str, base: CType) -> bool {
    match base {
        CType::U32 => ov_ty == "uint32_t",
        CType::U64 | CType::Uptr => matches!(ov_ty, "uint64_t" | "uintptr_t" | "size_t"),
        CType::Bool => ov_ty == "bool",
        CType::F32 => ov_ty == "float",
        CType::F64 => ov_ty == "double",
        CType::Void => false,
    }
}

fn stype_for_bits(bits: u8) -> &'static str {
    match bits {
        8 => "int8_t",
        16 => "int16_t",
        32 => "int32_t",
        _ => "int64_t",
    }
}

fn fmt_cmp_pred(lhs: &str, rhs: &str, bits: u8, cmp: crate::semantics::ir::CmpPred) -> String {
    use crate::semantics::ir::CmpPred::*;
    let stype = stype_for_bits(bits);
    let zero = if bits == 64 { "0ll" } else { "0" };
    match cmp {
        Eq => format!("(({lhs}) == ({rhs}))"),
        UnsignedLt => format!("(({lhs}) < ({rhs}))"),
        UnsignedLe => format!("(({lhs}) <= ({rhs}))"),
        SignedLt => format!("(({stype})({lhs}) < ({stype})({rhs}))"),
        SignedLe => format!("(({stype})({lhs}) <= ({stype})({rhs}))"),
        SubSignNeg => format!("(({stype})(({lhs}) - ({rhs})) < {zero})"),
    }
}

fn is_pointer_base_op(op: Op<Use>) -> Option<Slot> {
    match op {
        Op::Field32 {
            base: Use::Input(r),
            ..
        }
        | Op::Field64 {
            base: Use::Input(r),
            ..
        }
        | Op::WriteField32 {
            base: Use::Input(r),
            ..
        }
        | Op::WriteField64 {
            base: Use::Input(r),
            ..
        }
        | Op::SignedField {
            base: Use::Input(r),
            ..
        }
        | Op::NarrowField {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImm32 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImm64 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImmNarrow {
            base: Use::Input(r),
            ..
        }
        | Op::FieldUnsignedLtImm32 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualReg {
            base: Use::Input(r),
            ..
        }
        | Op::FieldBinOpReg {
            base: Use::Input(r),
            ..
        }
        | Op::FieldLoadSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::FieldLoadExt64 {
            base: Use::Input(r),
            ..
        }
        | Op::FieldWriteNarrow {
            base: Use::Input(r),
            ..
        }
        | Op::FieldWriteImm {
            base: Use::Input(r),
            ..
        }
        | Op::FieldRmw {
            base: Use::Input(r),
            ..
        }
        | Op::WriteFieldSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::FieldEqualImmSignedOff {
            base: Use::Input(r),
            ..
        }
        | Op::SignedField32To64 {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedLoad {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedStore {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedEqualImm {
            base: Use::Input(r),
            ..
        }
        | Op::IndexedEqualReg {
            base: Use::Input(r),
            ..
        }
        | Op::TableByte {
            base: Use::Input(r),
            ..
        }
        | Op::TableByte16 {
            base: Use::Input(r),
            ..
        }
        | Op::TableWord {
            base: Use::Input(r),
            ..
        }
        | Op::TableWord4 {
            base: Use::Input(r),
            ..
        }
        | Op::FloatFieldLoad {
            base: Use::Input(r),
            ..
        }
        | Op::FloatFieldStore {
            base: Use::Input(r),
            ..
        }
        | Op::TestFieldImm {
            base: Use::Input(r),
            ..
        }
        | Op::TestFieldReg {
            base: Use::Input(r),
            ..
        }
        | Op::ZeroFillField16 {
            base: Use::Input(r),
            ..
        } => Some(r),
        _ => None,
    }
}

fn stack_op_range(op: Op<Use>) -> Option<(i64, i64)> {
    match op {
        Op::Store32 { offset, .. }
        | Op::StoreImm32 { offset, .. }
        | Op::StackRmw32 { offset, .. }
        | Op::StackRmwImm32 { offset, .. }
        | Op::StackBinOp32 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 4))
        }
        Op::Store64 { offset, .. }
        | Op::StackRmw64 { offset, .. }
        | Op::StackBinOp64 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 8))
        }
        Op::FloatStoreStack { offset, double, .. }
        | Op::FloatReloadStack { offset, double, .. } => {
            let o = i64::from(offset);
            Some((o, o + if double { 8 } else { 4 }))
        }
        Op::Reload { offset, width, .. } => {
            let o = i64::from(offset);
            Some((o, o + i64::from(width.size())))
        }
        Op::ZeroFillStack16 { offset } => {
            let o = i64::from(offset);
            Some((o, o + 16))
        }
        Op::StackAddr { offset } => {
            let o = i64::from(offset);
            Some((o, o))
        }
        Op::StoreImm64 { offset, .. } => {
            let o = i64::from(offset);
            Some((o, o + 8))
        }
        Op::StackLoadBarrier { offset, width, .. } => {
            let o = i64::from(offset);
            Some((o, o + i64::from(width.size())))
        }
        _ => None,
    }
}

fn overlay_scalar_and_name(spec: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return (None, None, None);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() >= 2 {
        let last = parts.last().unwrap();
        let stars = last.bytes().take_while(|&b| b == b'*').count();
        let ident_raw = &last[stars..];
        let mut ty_part = parts[..parts.len() - 1].join(" ");
        if stars > 0 {
            ty_part.push(' ');
            ty_part.push_str(&last[..stars]);
        }
        let scalar = overlay::sanitize_c99_scalar_type(&ty_part);
        let comment = if scalar.is_none() {
            Some(trimmed.replace("*/", "* /").replace(['\n', '\r'], " "))
        } else {
            None
        };
        let name = if !ident_raw.is_empty() {
            Some(overlay::sanitize_c99_ident(ident_raw, "ov_var"))
        } else {
            None
        };
        return (scalar, name, comment);
    }
    if let Some(scalar) = overlay::sanitize_c99_scalar_type(trimmed) {
        (Some(scalar), None, None)
    } else if trimmed.ends_with('*') {
        (
            None,
            None,
            Some(trimmed.replace("*/", "* /").replace(['\n', '\r'], " ")),
        )
    } else {
        (
            None,
            Some(overlay::sanitize_c99_ident(trimmed, "ov_var")),
            None,
        )
    }
}

fn first_span(n: &Node) -> Span {
    n.marker
        .into_iter()
        .chain(n.frame.first().map(|(s, _, _)| *s))
        .chain(n.padding.first().copied())
        .chain(n.body.first().map(|a| a.source))
        .min_by_key(|s| s.va)
        .unwrap_or(n.end)
}

impl<'a> Emitter<'a> {
    fn new(p: &Program, pe: bool, overlay: &'a AnalystOverlay) -> Self {
        let plan = Plan::build(p);
        let root_va = p.nodes[0].start;
        let live = p.live_inputs();
        let wide_inputs = p.wide_inputs();
        let f32_inputs = p.float32_only_inputs();
        let mut bindings = Map::new();
        let mut observed_inputs = Set::<u8>::new();
        let mut pointers = Set::<u8>::new();
        let mut used_defs = Set::<usize>::new();
        let mut read_defs = Set::<usize>::new();
        let mut has_stack_ops = false;
        let mut has_stack_escape_or_barrier = false;
        let mut stack_min_off = 0i64;
        let mut stack_max_off = 0i64;

        let mut note_input = |u: Use| {
            if let Use::Input(r) = u {
                observed_inputs.insert(r.0);
            }
        };

        // First pass: collect body bindings/read_defs (ignoring stack reload/RMW/binop
        // `source`/`prev` links so unused store helpers stay unassigned).
        for n in &p.nodes {
            for phi in &n.phis {
                bindings.insert(phi.output.id, phi.output);
            }
            for a in &n.body {
                let id = a.output.id;
                bindings.insert(id, a.output);
                if let Some(r) = is_pointer_base_op(a.expr) {
                    pointers.insert(r.0);
                }
                if plan.dead_absorbed.contains(&id) {
                    a.expr.map(&mut note_input);
                    continue;
                }
                let op = plan.exprs[&id];
                if let Some(r) = is_pointer_base_op(op) {
                    pointers.insert(r.0);
                }
                if let Some((lo, hi)) = stack_op_range(op) {
                    has_stack_ops = true;
                    stack_min_off = stack_min_off.min(lo);
                    stack_max_off = stack_max_off.max(hi);
                }
                if matches!(op, Op::StackAddr { .. } | Op::StackLoadBarrier { .. }) {
                    has_stack_escape_or_barrier = true;
                }
                op.map(|v| {
                    note_input(v);
                    if let Use::Def(dep) = v {
                        // Stack reload/RMW ops read from `entry_rsp`, never from the C99
                        // variable holding the previous store helper's return value.
                        let ignored = match op {
                            Op::Reload { source, .. }
                            | Op::FloatReloadStack { source, .. }
                            | Op::StackBinOp32 { source, .. }
                            | Op::StackBinOp64 { source, .. } => source == Use::Def(dep),
                            Op::StackRmw32 { prev, .. } | Op::StackRmwImm32 { prev, .. } => {
                                prev == Use::Def(dep)
                            }
                            Op::StackLoadBarrier { barrier, .. } => barrier == Use::Def(dep),
                            _ => false,
                        };
                        if !ignored {
                            read_defs.insert(dep);
                        }
                    }
                });
            }
            if let Exit::If { condition: v, .. }
            | Exit::Switch { selector: v, .. }
            | Exit::Return(Some(v)) = n.exit
            {
                note_input(v);
                if let Use::Def(dep) = v {
                    read_defs.insert(dep);
                }
            }
        }

        // Mark emitted non-absorbed defs as used.
        for n in &p.nodes {
            for a in &n.body {
                let id = a.output.id;
                if plan.dead_absorbed.contains(&id)
                    || (plan.absorbed.contains(&id) && !read_defs.contains(&id))
                {
                    continue;
                }
                if read_defs.contains(&id) {
                    used_defs.insert(id);
                }
            }
        }
        // Any def referenced by a read must be marked used even if absorbed
        // (defensive: if read_defs contains it, we emit its assignment).
        for &id in &read_defs {
            if bindings.contains_key(&id) {
                used_defs.insert(id);
            }
        }

        // Live phis set (S2): backward reachability from `read_defs` (which excludes
        // stack reload/RMW/binop IR `source`/`prev` links) so stack-only promoted phis
        // never trigger `-Wunused-but-set-variable`.
        let mut phi_map: Map<usize, &Phi> = Map::new();
        for n in &p.nodes {
            for phi in &n.phis {
                phi_map.insert(phi.output.id, phi);
            }
        }
        let mut live_phis = Set::new();
        let mut work: Vec<usize> = read_defs.iter().copied().collect();
        while let Some(id) = work.pop() {
            if let Some(phi) = phi_map.get(&id)
                && live_phis.insert(id)
            {
                for v in phi.incoming.values() {
                    if let Use::Def(dep) = *v {
                        work.push(dep);
                    }
                }
            }
        }
        let _ = live;
        // Now collect bindings, incoming inputs, and read_defs strictly from `live_phis`.
        for n in &p.nodes {
            for phi in &n.phis {
                if !live_phis.contains(&phi.output.id) {
                    continue;
                }
                bindings.insert(phi.output.id, phi.output);
                used_defs.insert(phi.output.id);
                for v in phi.incoming.values() {
                    note_input(*v);
                    if let Use::Def(dep) = *v {
                        read_defs.insert(dep);
                        used_defs.insert(dep);
                    }
                }
            }
        }

        // Collect file-scope symbols (`g_<va>`, `revium_str_<va>`, `revium_tbl_<va>`) FIRST
        // and reserve them in `used_names` so no analyst rename can collide or shadow them (M11).
        let mut ro_strings_used = Map::new();
        let mut globals = Map::<u64, CType>::new();
        let mut static_tables = Map::<u64, StaticTable>::new();
        for n in &p.nodes {
            for a in &n.body {
                if plan.dead_absorbed.contains(&a.output.id) {
                    continue;
                }
                match plan.exprs[&a.output.id] {
                    Op::Address64(va) => {
                        if let Some(s) = p.ro_strings.get(&va) {
                            ro_strings_used.insert(va, s.clone());
                        }
                    }
                    Op::ReadRip32 { va } | Op::WriteRip32 { va, .. } => {
                        globals.entry(va).or_insert(CType::U32);
                    }
                    Op::ReadRip64 { va } | Op::WriteRip64 { va, .. } => {
                        globals.insert(va, CType::U64);
                    }
                    Op::TableByte { span, bytes, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Bytes(bytes.to_vec()));
                    }
                    Op::TableByte16 { span, bytes, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Bytes(bytes.to_vec()));
                    }
                    Op::TableWord { span, words, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Words(words.to_vec()));
                    }
                    Op::TableWord4 { span, words, .. } => {
                        static_tables
                            .entry(span.va)
                            .or_insert_with(|| StaticTable::Words(words.to_vec()));
                    }
                    _ => {}
                }
            }
        }

        // Reserve global/function identifier namespace FIRST so locals and params
        // never collide with globals, strings, tables, root function name, or callees.
        let mut used_names = Set::new();
        used_names.insert("revium_stack".to_owned());
        used_names.insert("entry_rsp".to_owned());
        for &va in globals.keys() {
            used_names.insert(format!("g_{va:x}"));
        }
        for &va in ro_strings_used.keys() {
            used_names.insert(format!("revium_str_{va:x}"));
        }
        for &va in static_tables.keys() {
            used_names.insert(format!("revium_tbl_{va:x}"));
        }
        let fn_name = alloc_unique(&overlay.c99_function_name(root_va), &mut used_names);

        // Collect and sanitize callees deterministically by VA.
        let mut callees = Map::<u64, CalleeSpec>::new();
        for n in &p.nodes {
            for a in &n.body {
                if plan.dead_absorbed.contains(&a.output.id) {
                    continue;
                }
                let op = plan.exprs[&a.output.id];
                match op {
                    Op::CallResult {
                        target,
                        arg_count,
                        wide_args,
                        wide_return,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(4);
                        let ret_ty = if wide_return { CType::U64 } else { CType::U32 };
                        let mut params = Vec::with_capacity(count);
                        for i in 0..count {
                            params.push(if (wide_args & (1u8 << i)) != 0 {
                                CType::U64
                            } else {
                                CType::U32
                            });
                        }
                        let raw_name = overlay.c99_function_name(target);
                        let entry = callees.entry(target).or_insert_with(|| CalleeSpec {
                            va: target,
                            name: raw_name,
                            original_name: None,
                            provenance: crate::semantics::ir::CallProvenance::VerifiedSummary,
                            tail: false,
                            ret_ty,
                            params: params.clone(),
                            noreturn: false,
                        });
                        entry.ret_ty = entry.ret_ty.unify(ret_ty);
                        if params.len() > entry.params.len() {
                            entry.params.resize(params.len(), CType::U32);
                        }
                        for (i, pt) in params.into_iter().enumerate() {
                            entry.params[i] = entry.params[i].unify(pt);
                        }
                    }
                    Op::AbiCall {
                        target,
                        args,
                        arg_count,
                        wide_args,
                        fp_args,
                        fp_return,
                        wide_return,
                        provenance,
                        tail,
                        import_name,
                        noreturn,
                        ..
                    } => {
                        let count = usize::from(arg_count).min(6);
                        let ret_ty = match fp_return {
                            Some(crate::semantics::FpType::Float32) => CType::F32,
                            Some(crate::semantics::FpType::Float64) => CType::F64,
                            None if noreturn && !read_defs.contains(&a.output.id) => CType::Void,
                            None if wide_return => CType::U64,
                            None => CType::U32,
                        };
                        let known_fp_tys = import_name.as_ref().and_then(|s| {
                            super::super::fp_abi::known_math_fp_arg_types(s.as_str())
                        });
                        let mut params = Vec::with_capacity(count);
                        for (i, arg) in args.iter().enumerate().take(count) {
                            let pt = if (fp_args & (1u8 << i)) != 0 {
                                match arg {
                                    Some(Use::Def(id))
                                        if bindings
                                            .get(id)
                                            .is_some_and(|b| b.ty == Type::Float32) =>
                                    {
                                        CType::F32
                                    }
                                    Some(Use::Input(r)) => {
                                        let from_sig = known_fp_tys.and_then(|tys| {
                                            if crate::semantics::stack::is_xmm(*r) {
                                                let idx = usize::from(
                                                    r.0 - crate::semantics::stack::XMM_BASE,
                                                );
                                                tys.get(idx).copied()
                                            } else {
                                                None
                                            }
                                        });
                                        if from_sig == Some(Type::Float32)
                                            || f32_inputs.contains(&r.0)
                                        {
                                            CType::F32
                                        } else {
                                            CType::F64
                                        }
                                    }
                                    _ => CType::F64,
                                }
                            } else if (wide_args & (1u8 << i)) != 0 {
                                CType::U64
                            } else {
                                CType::U32
                            };
                            params.push(pt);
                        }
                        let raw_name = match import_name {
                            Some(sym) => overlay.c99_import_name(sym.as_str(), target),
                            None => overlay.c99_function_name(target),
                        };
                        let orig_name = import_name.map(|s| s.as_str().to_owned());
                        let entry = callees.entry(target).or_insert_with(|| CalleeSpec {
                            va: target,
                            name: raw_name,
                            original_name: orig_name,
                            provenance,
                            tail,
                            ret_ty,
                            params: params.clone(),
                            noreturn,
                        });
                        entry.tail |= tail;
                        if entry.ret_ty == CType::Void && ret_ty != CType::Void {
                            entry.ret_ty = ret_ty;
                        } else if ret_ty != CType::Void {
                            entry.ret_ty = entry.ret_ty.unify(ret_ty);
                        }
                        entry.noreturn |= noreturn;
                        if params.len() > entry.params.len() {
                            entry.params.resize(params.len(), CType::U32);
                        }
                        for (i, pt) in params.into_iter().enumerate() {
                            entry.params[i] = entry.params[i].unify(pt);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Build positional ABI parameter list (filling skipped intermediate slots!).
        let int_abi = abi_int_slots(pe);
        let fp_base = crate::semantics::stack::XMM_BASE;
        let fp_cap = abi_fp_count(pe);

        let max_int_pos = int_abi
            .iter()
            .enumerate()
            .filter_map(|(i, s)| observed_inputs.contains(s).then_some(i + 1))
            .max()
            .unwrap_or(0);
        let max_fp_pos = (0..fp_cap)
            .filter_map(|i| {
                observed_inputs
                    .contains(&(fp_base + i as u8))
                    .then_some(i + 1)
            })
            .max()
            .unwrap_or(0);

        let input_ctype = |slot: u8| -> CType {
            if crate::semantics::stack::is_xmm(Slot(slot)) {
                if f32_inputs.contains(&slot) {
                    CType::F32
                } else {
                    CType::F64
                }
            } else if pointers.contains(&slot) {
                CType::Uptr
            } else if wide_inputs.contains(&slot) {
                CType::U64
            } else {
                CType::U32
            }
        };

        let mut params = Vec::new();
        let mut param_by_slot = Map::new();

        let push_param = |slot: Option<Slot>,
                          pos: Option<usize>,
                          default_name: String,
                          default_ty: CType,
                          used: bool,
                          params: &mut Vec<ParamSpec>,
                          param_by_slot: &mut Map<u8, usize>,
                          used_names: &mut Set<String>,
                          needs_stdbool: &mut bool,
                          needs_stddef: &mut bool| {
            let ov = slot.and_then(|s| overlay.param_override(s, pos, pe));
            let (ov_ty, ov_name, mut ov_comment) = match ov {
                Some(ref o) => overlay_scalar_and_name(&o.raw_spec),
                None => (None, None, None),
            };
            let decl_ty = match ov_ty {
                Some(t) if is_compatible_c99_overlay_type(&t, default_ty) => t,
                Some(_) => {
                    if let Some(ref o) = ov {
                        ov_comment = Some(o.raw_spec.clone());
                    }
                    default_ty.c_name().to_owned()
                }
                None => default_ty.c_name().to_owned(),
            };
            if decl_ty == "bool" {
                *needs_stdbool = true;
            }
            if decl_ty == "size_t" {
                *needs_stddef = true;
            }
            let preferred = ov_name.unwrap_or(default_name);
            let name = alloc_unique(&preferred, used_names);
            let idx = params.len();
            if let Some(s) = slot {
                param_by_slot.insert(s.0, idx);
            }
            params.push(ParamSpec {
                name,
                c_ty: default_ty,
                decl_ty,
                overlay_comment: ov_comment,
                used,
            });
        };

        let mut needs_stdbool = false;
        let mut needs_stddef = false;

        for pos in 1..=max_int_pos {
            let slot = int_abi[pos - 1];
            let used = observed_inputs.contains(&slot);
            push_param(
                Some(Slot(slot)),
                Some(pos),
                format!("arg{pos}"),
                input_ctype(slot),
                used,
                &mut params,
                &mut param_by_slot,
                &mut used_names,
                &mut needs_stdbool,
                &mut needs_stddef,
            );
        }
        for pos in 1..=max_fp_pos {
            let slot = fp_base + (pos - 1) as u8;
            let used = observed_inputs.contains(&slot);
            push_param(
                Some(Slot(slot)),
                Some(pos),
                format!("fp_arg{pos}"),
                input_ctype(slot),
                used,
                &mut params,
                &mut param_by_slot,
                &mut used_names,
                &mut needs_stdbool,
                &mut needs_stddef,
            );
        }
        // Any remaining non-ABI live-in register inputs (e.g., rax/rbx/r12).
        for &slot in &observed_inputs {
            if param_by_slot.contains_key(&slot) {
                continue;
            }
            let reg = display::slot(Slot(slot));
            push_param(
                Some(Slot(slot)),
                None,
                format!("in_{reg}"),
                input_ctype(slot),
                true,
                &mut params,
                &mut param_by_slot,
                &mut used_names,
                &mut needs_stdbool,
                &mut needs_stddef,
            );
        }

        // Infer return type deterministically (never "unknown").
        let mut ret_ty_opt: Option<CType> = None;
        for n in &p.nodes {
            if let Exit::Return(Some(v)) = n.exit {
                let t = match v {
                    Use::Def(id) => CType::from_ir(bindings[&id].ty),
                    Use::Input(r) => input_ctype(r.0),
                };
                ret_ty_opt = Some(ret_ty_opt.map_or(t, |prev| prev.unify(t)));
            }
        }
        let ret_ty = ret_ty_opt.unwrap_or(CType::Void);
        if ret_ty == CType::Bool {
            needs_stdbool = true;
        }

        // Bind callee names now that `params` and `ret_ty` are finalized, reusing
        // `fn_name` directly for matching self-recursive calls (S1).
        let mut callee_name_by_va = Map::new();
        let mut self_recursive_va = None;
        for (&va, spec) in &mut callees {
            let matches_self = va == root_va
                && spec.ret_ty == ret_ty
                && spec.params.len() == params.len()
                && params.iter().zip(&spec.params).all(|(p, sp)| p.c_ty == *sp);
            if matches_self {
                spec.name = fn_name.clone();
                callee_name_by_va.insert(va, fn_name.clone());
                self_recursive_va = Some(va);
            } else {
                let unique = alloc_unique(&spec.name, &mut used_names);
                spec.name = unique.clone();
                callee_name_by_va.insert(va, unique);
            }
        }

        // Pre-allocate unique C99 names for all used local bindings.
        let mut var_names = Map::new();
        let mut var_types = Map::new();
        let mut var_decl_tys = Map::new();
        let mut var_comments = Map::new();
        for (&id, &b) in &bindings {
            if !used_defs.contains(&id) {
                continue;
            }
            let base_ty = CType::from_ir(b.ty);
            if base_ty == CType::Bool {
                needs_stdbool = true;
            }
            // Check for field overlay rename on the defining op.
            let mut preferred = default_var_name(b);
            let mut decl_ty = base_ty.c_name().to_owned();
            let mut comment = None;
            if let Some(op) = plan.exprs.get(&id)
                && !op.is_predicate()
                && let Some((Use::Input(slot), off, _)) = op.field_signed()
                && let Some(ov) = overlay.field_override(slot, i64::from(off), pe)
            {
                let (ov_ty, ov_name, mut ov_comment) = overlay_scalar_and_name(&ov.raw_spec);
                if let Some(n) = ov_name {
                    preferred = n;
                }
                if let Some(t) = ov_ty {
                    if is_compatible_c99_overlay_type(&t, base_ty) {
                        if t == "bool" {
                            needs_stdbool = true;
                        }
                        if t == "size_t" {
                            needs_stddef = true;
                        }
                        decl_ty = t;
                    } else {
                        ov_comment = Some(ov.raw_spec.clone());
                    }
                }
                comment = ov_comment;
            }
            let name = alloc_unique(&preferred, &mut used_names);
            var_names.insert(id, name);
            var_types.insert(id, base_ty);
            var_decl_tys.insert(id, decl_ty);
            if let Some(c) = comment {
                var_comments.insert(id, c);
            }
        }

        // Pre-allocate parallel-copy staging temporaries for phis.
        let mut phi_temps = Map::new();
        for &id in &live_phis {
            let tmp = alloc_unique(&format!("next_{id}"), &mut used_names);
            phi_temps.insert(id, tmp);
        }

        let call_evidence = p.call_evidence(pe);
        let call_evidence_by_site: Map<u64, CallEvidence> =
            call_evidence.iter().map(|c| (c.site, c.clone())).collect();
        let return_evidence = p.return_evidence();

        Self {
            pe,
            overlay,
            plan,
            root_va,
            fn_name,
            ret_ty,
            params,
            param_by_slot,
            var_names,
            var_types,
            var_decl_tys,
            var_comments,
            call_evidence_by_site,
            return_evidence,
            call_evidence,
            used_defs,
            read_defs,
            live_phis,
            phi_temps,
            used_phi_temps: Set::new(),
            helpers: Set::new(),
            needs_stdbool,
            needs_stddef,
            needs_string: false,
            needs_math: false,
            ro_strings_used,
            globals,
            static_tables,
            callees,
            callee_name_by_va,
            self_recursive_va,
            has_stack_ops,
            has_stack_escape_or_barrier,
            stack_min_off,
            stack_max_off,
            label_targets: Set::new(),
            rows: Vec::new(),
            covered_vas: Set::new(),
        }
    }

    fn use_helper(&mut self, h: Helper) -> &'static str {
        self.helpers.insert(h);
        if h.needs_string_h() {
            self.needs_string = true;
        }
        if h.needs_stdbool_h() {
            self.needs_stdbool = true;
        }
        if h.needs_math_h() {
            self.needs_math = true;
        }
        h.name()
    }

    fn use_name(&self, u: Use) -> String {
        match u {
            Use::Input(s) => self.params[self.param_by_slot[&s.0]].name.clone(),
            Use::Def(id) => self.var_names[&id].clone(),
        }
    }

    fn use_type(&self, u: Use) -> CType {
        match u {
            Use::Input(s) => self.params[self.param_by_slot[&s.0]].c_ty,
            Use::Def(id) => self.var_types[&id],
        }
    }

    fn word(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::U32 => name,
            CType::U64 | CType::Uptr => format!("(uint32_t)({name})"),
            CType::Bool => format!("({name} ? 1u : 0u)"),
            CType::F32 | CType::F64 => format!("(uint32_t)({name})"),
            CType::Void => "0u".into(),
        }
    }

    fn wide(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::U64 => name,
            CType::U32 => format!("(uint64_t)({name})"),
            CType::Uptr => format!("(uint64_t)({name})"),
            CType::Bool => format!("({name} ? 1ull : 0ull)"),
            CType::F32 | CType::F64 => format!("(uint64_t)({name})"),
            CType::Void => "0ull".into(),
        }
    }

    fn addr(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::Uptr => name,
            CType::U64 | CType::U32 => format!("(uintptr_t)({name})"),
            _ => format!("(uintptr_t)({name})"),
        }
    }

    fn raw(&self, u: Use) -> String {
        self.use_name(u)
    }

    fn f32_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::F32 => name,
            CType::F64 => format!("(float)({name})"),
            _ => format!("(float)({name})"),
        }
    }

    fn f64_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::F64 => name,
            CType::F32 => format!("(double)({name})"),
            _ => format!("(double)({name})"),
        }
    }

    fn bool_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::Bool => name,
            CType::F32 | CType::F64 => format!("(({name}) != 0.0)"),
            _ => format!("(({name}) != 0)"),
        }
    }

    fn fmt_f64(&mut self, bits: u64) -> String {
        let v = f64::from_bits(bits);
        if v.is_nan() {
            self.needs_math = true;
            return "nan(\"\")".into();
        }
        if v.is_infinite() {
            self.needs_math = true;
            return if v.is_sign_negative() {
                "(-INFINITY)".into()
            } else {
                "INFINITY".into()
            };
        }
        if v == 0.0 {
            return if v.is_sign_negative() {
                "(-0.0)".into()
            } else {
                "0.0".into()
            };
        }
        let s = format!("{v}");
        let lit = if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        };
        if v < 0.0 { format!("({lit})") } else { lit }
    }

    fn fmt_f32(&mut self, bits: u32) -> String {
        let v = f32::from_bits(bits);
        if v.is_nan() {
            self.needs_math = true;
            return "nanf(\"\")".into();
        }
        if v.is_infinite() {
            self.needs_math = true;
            return if v.is_sign_negative() {
                "(-INFINITY)".into()
            } else {
                "INFINITY".into()
            };
        }
        if v == 0.0 {
            return if v.is_sign_negative() {
                "(-0.0f)".into()
            } else {
                "0.0f".into()
            };
        }
        let s = format!("{v}");
        let lit = if s.contains('.') || s.contains('e') || s.contains('E') {
            format!("{s}f")
        } else {
            format!("{s}.0f")
        };
        if v < 0.0 { format!("({lit})") } else { lit }
    }

    fn read_le_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::ReadLe8),
            16 => self.use_helper(Helper::ReadLe16),
            32 => self.use_helper(Helper::ReadLe32),
            _ => self.use_helper(Helper::ReadLe64),
        }
    }

    fn store_le_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::StoreLe8),
            16 => self.use_helper(Helper::StoreLe16),
            32 => self.use_helper(Helper::StoreLe32),
            _ => self.use_helper(Helper::StoreLe64),
        }
    }

    fn sign_extend_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::SignExtendI8),
            16 => self.use_helper(Helper::SignExtendI16),
            32 => self.use_helper(Helper::SignExtendI32),
            _ => self.use_helper(Helper::SignExtendI64),
        }
    }

    fn sign_extend_64_from_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::SignExtendI64FromI8),
            16 => self.use_helper(Helper::SignExtendI64FromI16),
            32 => self.use_helper(Helper::SignExtendI64FromI32),
            _ => self.use_helper(Helper::SignExtendI64FromI64),
        }
    }

    fn fmt_fp_pred(&mut self, pred: crate::semantics::FloatPred, lhs: &str, rhs: &str) -> String {
        use crate::semantics::FloatPred;
        match pred {
            FloatPred::Gt => format!("(({lhs}) > ({rhs}))"),
            FloatPred::Ge => format!("(({lhs}) >= ({rhs}))"),
            FloatPred::LtOrUnordered => {
                let u = self.use_helper(Helper::IsUnordered);
                format!("((({lhs}) < ({rhs})) || {u}((double)({lhs}), (double)({rhs})))")
            }
            FloatPred::LeOrUnordered => {
                let u = self.use_helper(Helper::IsUnordered);
                format!("((({lhs}) <= ({rhs})) || {u}((double)({lhs}), (double)({rhs})))")
            }
            FloatPred::EqOrUnordered => {
                let u = self.use_helper(Helper::IsUnordered);
                format!("((({lhs}) == ({rhs})) || {u}((double)({lhs}), (double)({rhs})))")
            }
            FloatPred::NeOrOrdered => {
                let o = self.use_helper(Helper::IsOrdered);
                format!("((({lhs}) != ({rhs})) && {o}((double)({lhs}), (double)({rhs})))")
            }
            FloatPred::Unordered => {
                let u = self.use_helper(Helper::IsUnordered);
                format!("{u}((double)({lhs}), (double)({rhs}))")
            }
            FloatPred::Ordered => {
                let o = self.use_helper(Helper::IsOrdered);
                format!("{o}((double)({lhs}), (double)({rhs}))")
            }
        }
    }

    fn render_op(&mut self, op: Op<Use>) -> String {
        use Op::*;
        match op {
            Constant32(n) => format!("{n}u"),
            Constant64(n) => format!("{n}ull"),
            Move64(x) | CopyWide(x) => self.wide(x),
            Copy32(x) => self.word(x),
            Add32(x, y) => format!("({} + {})", self.word(x), self.word(y)),
            Sub32(x, y) => format!("({} - {})", self.word(x), self.word(y)),
            Multiply32(x, y) => format!("({} * {})", self.word(x), self.word(y)),
            And32(x, y) => format!("({} & {})", self.word(x), self.word(y)),
            Or32(x, y) => format!("({} | {})", self.word(x), self.word(y)),
            Xor32(x, y) => format!("({} ^ {})", self.word(x), self.word(y)),
            AddImmediate(x, k) => format!("({} + {k}u)", self.word(x)),
            SubImmediate(x, k) => format!("({} - {k}u)", self.word(x)),
            Multiply(x, k) => format!("({} * {k}u)", self.word(x)),
            AndImmediate(x, k) => format!("({} & {k:#x}u)", self.word(x)),
            OrImmediate(x, k) => format!("({} | {k:#x}u)", self.word(x)),
            XorImmediate(x, k) => format!("({} ^ {k:#x}u)", self.word(x)),
            ByteLogic32(x, m, n) if m == !n => format!("({} | {n:#x}u)", self.word(x)),
            ByteLogic32(x, m, n) => format!("(({} & {m:#x}u) ^ {n:#x}u)", self.word(x)),
            Neg32(x) => format!("(0u - {})", self.word(x)),
            Not32(x) => format!("(~({}))", self.word(x)),
            ShiftLeft(x, n) => format!("({} << {n}u)", self.word(x)),
            ShiftRight(x, n) => format!("({} >> {n}u)", self.word(x)),
            ShiftArith32(x, n) => {
                let h = self.use_helper(Helper::Sar32);
                format!("{h}({}, {n}u)", self.word(x))
            }
            ShiftLeftVar32(x, c) => format!("({} << ({} & 31u))", self.word(x), self.word(c)),
            ShiftRightVar32(x, c) => format!("({} >> ({} & 31u))", self.word(x), self.word(c)),
            ShiftArithVar32(x, c) => {
                let h = self.use_helper(Helper::Sar32);
                format!("{h}({}, {} & 31u)", self.word(x), self.word(c))
            }
            RotateImmediate(x, n) => {
                let h = self.use_helper(Helper::RotateLeft32);
                format!("{h}({}, {n}u)", self.word(x))
            }
            RotateLeft32(x, n) => {
                let h = self.use_helper(Helper::RotateLeft32);
                format!("{h}({}, {})", self.word(x), self.word(n))
            }
            RotateRight32(x, n) => {
                let h = self.use_helper(Helper::RotateRight32);
                format!("{h}({}, {})", self.word(x), self.word(n))
            }
            Add64(x, y) => format!("({} + {})", self.wide(x), self.wide(y)),
            Sub64(x, y) => format!("({} - {})", self.wide(x), self.wide(y)),
            AddImm64(x, k) => format!("({} + {k}ull)", self.wide(x)),
            SubImm64(x, k) => format!("({} - {k}ull)", self.wide(x)),
            And64(x, y) => format!("({} & {})", self.wide(x), self.wide(y)),
            Or64(x, y) => format!("({} | {})", self.wide(x), self.wide(y)),
            Xor64(x, y) => format!("({} ^ {})", self.wide(x), self.wide(y)),
            AndImm64(x, k) => format!("({} & {k:#x}ull)", self.wide(x)),
            OrImm64(x, k) => format!("({} | {k:#x}ull)", self.wide(x)),
            XorImm64(x, k) => format!("({} ^ {k:#x}ull)", self.wide(x)),
            Not64(x) => format!("(~({}))", self.wide(x)),
            Neg64(x) => format!("(0ull - {})", self.wide(x)),
            ShiftLeft64(x, n) => format!("({} << {n}u)", self.wide(x)),
            ShiftRight64(x, n) => format!("({} >> {n}u)", self.wide(x)),
            ShiftArith64(x, n) => {
                let h = self.use_helper(Helper::Sar64);
                format!("{h}({}, {n}u)", self.wide(x))
            }
            ShiftLeftVar64(x, c) => format!("({} << ({} & 63u))", self.wide(x), self.word(c)),
            ShiftRightVar64(x, c) => format!("({} >> ({} & 63u))", self.wide(x), self.word(c)),
            ShiftArithVar64(x, c) => {
                let h = self.use_helper(Helper::Sar64);
                format!("{h}({}, {} & 63u)", self.wide(x), self.word(c))
            }
            RotateLeftVar64(x, c) => {
                let h = self.use_helper(Helper::RotateLeft64);
                format!("{h}({}, {} & 63u)", self.wide(x), self.word(c))
            }
            RotateRightVar64(x, c) => {
                let h = self.use_helper(Helper::RotateRight64);
                format!("{h}({}, {} & 63u)", self.wide(x), self.word(c))
            }
            Mul64(a, b) => format!("({} * {})", self.wide(a), self.wide(b)),
            MulImm64(a, k) => format!("({} * {k:#x}ull)", self.wide(a)),
            MulOverflow64(a, b) => {
                let h = self.use_helper(Helper::MulOverflow64);
                format!("{h}({}, {})", self.wide(a), self.wide(b))
            }
            Product64(x, y) => {
                let h = self.use_helper(Helper::MulWide32);
                format!("{h}({}, {})", self.word(x), self.word(y))
            }
            Upper32(x) => {
                let h = self.use_helper(Helper::Upper32);
                format!("{h}({})", self.wide(x))
            }
            Quotient32(lo, hi, d) => {
                let h = self.use_helper(Helper::Div32);
                format!(
                    "{h}({}, {}, {})",
                    self.word(lo),
                    self.word(hi),
                    self.word(d)
                )
            }
            Div64(lo, hi, d) => {
                let h = self.use_helper(Helper::Div64);
                format!(
                    "{h}({}, {}, {})",
                    self.wide(hi),
                    self.wide(lo),
                    self.wide(d)
                )
            }
            ScaledAdd(x, y, k, 0) if x == y => {
                format!("({} * {}u)", self.word(x), k.wrapping_add(1))
            }
            ScaledAdd(x, y, k, d) => {
                let rhs = if k == 1 {
                    self.word(y)
                } else {
                    format!("({} * {k}u)", self.word(y))
                };
                if d == 0 {
                    format!("({} + {rhs})", self.word(x))
                } else {
                    format!("({} + {rhs} + {d}u)", self.word(x))
                }
            }
            ScaledAdd64(x, y, k, d) => {
                let rhs = if k == 1 {
                    self.wide(y)
                } else {
                    format!("({} * {k}ull)", self.wide(y))
                };
                if d == 0 {
                    format!("({} + {rhs})", self.wide(x))
                } else {
                    format!("({} + {rhs} + {d}ull)", self.wide(x))
                }
            }
            ScaledRemainder32(q, x, y, k) => {
                format!(
                    "(({} - ({} * {})) * {k}u)",
                    self.word(x),
                    self.word(q),
                    self.word(y)
                )
            }
            InsertLow(x, y, w) => format!(
                "(({} & {:#x}u) | ({} & {:#x}u))",
                self.word(x),
                !w.mask(),
                self.word(y),
                w.mask()
            ),
            ZeroExtend(x, w) => format!("({} & {:#x}u)", self.word(x), w.mask()),
            ZeroExtend64(x, w) => format!("((uint64_t)({} & {:#x}u))", self.word(x), w.mask()),
            SignExtend(x, w) => {
                let h = self.sign_extend_helper(w.bits() as u8);
                format!("{h}({} & {:#x}u)", self.word(x), w.mask())
            }
            SignExtend32To64(x) => {
                let h = self.use_helper(Helper::SignExtendI64);
                format!("{h}({})", self.word(x))
            }
            SignExtend64(x, w) => {
                let h = self.sign_extend_64_from_helper(w.bits() as u8);
                format!("{h}({} & {:#x}u)", self.word(x), w.mask())
            }
            Equal32(x, y) => format!("({} == {})", self.word(x), self.word(y)),
            EqualImmediate(x, k) => format!("({} == {k}u)", self.word(x)),
            Equal64(x, y) => format!("({} == {})", self.wide(x), self.wide(y)),
            EqualImm64(x, k) => format!("({} == {k}ull)", self.wide(x)),
            SignedLt32(x, y) => {
                format!(
                    "((int32_t)({}) < (int32_t)({}))",
                    self.word(x),
                    self.word(y)
                )
            }
            SignedLe32(x, y) => {
                format!(
                    "((int32_t)({}) <= (int32_t)({}))",
                    self.word(x),
                    self.word(y)
                )
            }
            SignedLtImmediate(x, k) => {
                format!("((int32_t)({}) < {})", self.word(x), fmt_s32(k))
            }
            SignedLeImmediate(x, k) => {
                format!("((int32_t)({}) <= {})", self.word(x), fmt_s32(k))
            }
            UnsignedLt32(x, y) => format!("({} < {})", self.word(x), self.word(y)),
            UnsignedLe32(x, y) => format!("({} <= {})", self.word(x), self.word(y)),
            UnsignedLtImmediate(x, k) => format!("({} < {k}u)", self.word(x)),
            UnsignedLeImmediate(x, k) => format!("({} <= {k}u)", self.word(x)),
            SignedLt64(x, y) => {
                format!(
                    "((int64_t)({}) < (int64_t)({}))",
                    self.wide(x),
                    self.wide(y)
                )
            }
            SignedLe64(x, y) => {
                format!(
                    "((int64_t)({}) <= (int64_t)({}))",
                    self.wide(x),
                    self.wide(y)
                )
            }
            SignedLtImm64(x, k) => {
                format!("((int64_t)({}) < {})", self.wide(x), fmt_s64(k))
            }
            SignedLeImm64(x, k) => {
                format!("((int64_t)({}) <= {})", self.wide(x), fmt_s64(k))
            }
            UnsignedLt64(x, y) => format!("({} < {})", self.wide(x), self.wide(y)),
            UnsignedLe64(x, y) => format!("({} <= {})", self.wide(x), self.wide(y)),
            UnsignedLtImm64(x, k) => format!("({} < {k}ull)", self.wide(x)),
            UnsignedLeImm64(x, k) => format!("({} <= {k}ull)", self.wide(x)),
            Test32(x, y) if x == y => format!("({} == 0u)", self.word(x)),
            Test32(x, y) => format!("(({} & {}) == 0u)", self.word(x), self.word(y)),
            Test64(x, y) if x == y => format!("({} == 0ull)", self.wide(x)),
            Test64(x, y) => format!("(({} & {}) == 0ull)", self.wide(x), self.wide(y)),
            TestImm32(x, k) => format!("(({} & {k:#x}u) == 0u)", self.word(x)),
            TestImm32Sign(x, k) => format!("((int32_t)({} & {k:#x}u) < 0)", self.word(x)),
            TestImm64(x, k) => format!("(({} & {k:#x}ull) == 0ull)", self.wide(x)),
            TestImm64Sign(x, k) => format!("((int64_t)({} & {k:#x}ull) < 0ll)", self.wide(x)),
            TestNarrow(a, b, w) => format!(
                "((({} & {:#x}u) & ({} & {:#x}u)) == 0u)",
                self.word(a),
                w.mask(),
                self.word(b),
                w.mask()
            ),
            TestNarrowSign(a, b, w) => format!(
                "(({})(({} & {:#x}u) & ({} & {:#x}u)) < 0)",
                stype_for_bits(w.bits() as u8),
                self.word(a),
                w.mask(),
                self.word(b),
                w.mask()
            ),
            TestNarrowImm(a, k, w) => {
                format!(
                    "(({} & {:#x}u) == 0u)",
                    self.word(a),
                    u32::from(k) & w.mask()
                )
            }
            TestNarrowImmSign(a, k, w) => format!(
                "(({})({} & {:#x}u) < 0)",
                stype_for_bits(w.bits() as u8),
                self.word(a),
                u32::from(k) & w.mask()
            ),
            TestByte(a, b) => format!(
                "((({} & 0xffu) & ({} & 0xffu)) == 0u)",
                self.word(a),
                self.word(b)
            ),
            MaskedZero(x, m) => format!("(({} & {m:#x}u) == 0u)", self.word(x)),
            IsZero(x) => format!("({} == 0u)", self.word(x)),
            NotZero32(x) => format!("({} != 0u)", self.word(x)),
            NotZero64(x) => format!("({} != 0ull)", self.wide(x)),
            Borrow32(_, x, y) => format!("({} < {})", self.word(x), self.word(y)),
            BorrowMask64(c) => format!("({} ? 0xffffffffffffffffull : 0ull)", self.bool_val(c)),
            SignLtZero32(x) => format!("((int32_t)({}) < 0)", self.word(x)),
            SignLtZero64(x) => format!("((int64_t)({}) < 0ll)", self.wide(x)),
            SubSignLtZero32(x, y) => {
                format!("((int32_t)({} - {}) < 0)", self.word(x), self.word(y))
            }
            SubSignLtZero64(x, y) => {
                format!("((int64_t)({} - {}) < 0ll)", self.wide(x), self.wide(y))
            }
            CompareNarrow(a, b, w) => format!(
                "(({} & {:#x}u) == ({} & {:#x}u))",
                self.word(a),
                w.mask(),
                self.word(b),
                w.mask()
            ),
            UnsignedLtNarrow(a, b, w) => format!(
                "(({} & {:#x}u) < ({} & {:#x}u))",
                self.word(a),
                w.mask(),
                self.word(b),
                w.mask()
            ),
            CompareNarrowImm(a, k, w) => {
                format!("(({} & {:#x}u) == {k:#x}u)", self.word(a), w.mask())
            }
            BitTestImm32(x, bit) => format!("((({} >> {}u) & 1u) != 0u)", self.word(x), bit & 31),
            BitTestImm64(x, bit) => {
                format!("((({} >> {}u) & 1ull) != 0ull)", self.wide(x), bit & 63)
            }
            BitTestReg32(x, bit) => format!(
                "((({} >> ({} & 31u)) & 1u) != 0u)",
                self.word(x),
                self.word(bit)
            ),
            BitTestReg64(x, bit) => format!(
                "((({} >> ({} & 63u)) & 1ull) != 0ull)",
                self.wide(x),
                self.word(bit)
            ),
            Select32(c, x, y) => {
                let h = self.use_helper(Helper::Select32);
                format!(
                    "{h}({}, {}, {})",
                    self.bool_val(c),
                    self.word(x),
                    self.word(y)
                )
            }
            Select64(c, x, y) => {
                let h = self.use_helper(Helper::Select64);
                format!(
                    "{h}({}, {}, {})",
                    self.bool_val(c),
                    self.wide(x),
                    self.wide(y)
                )
            }
            SelectBelow32(a, b, x, y) => {
                let h = self.use_helper(Helper::Select32);
                format!(
                    "{h}(({} < {}), {}, {})",
                    self.word(a),
                    self.word(b),
                    self.word(x),
                    self.word(y)
                )
            }
            SelectPred32 { pred, yes, no } => {
                format!(
                    "({} ? {} : {})",
                    self.bool_val(pred),
                    self.word(yes),
                    self.word(no)
                )
            }
            SelectCmp32 {
                lhs,
                rhs,
                pred,
                invert,
                yes,
                no,
                ..
            } => {
                let cond = fmt_cmp_pred(&self.word(lhs), &self.word(rhs), 32, pred);
                let cond = if invert { format!("!({cond})") } else { cond };
                format!("({cond} ? {} : {})", self.word(yes), self.word(no))
            }
            SelectCmp64 {
                lhs,
                rhs,
                pred,
                invert,
                yes,
                no,
                ..
            } => {
                let cond = fmt_cmp_pred(&self.wide(lhs), &self.wide(rhs), 64, pred);
                let cond = if invert { format!("!({cond})") } else { cond };
                format!("({cond} ? {} : {})", self.wide(yes), self.wide(no))
            }
            SelectNonZero64(t, yes, no) => {
                format!(
                    "(({} != 0ull) ? {} : {})",
                    self.wide(t),
                    self.wide(yes),
                    self.wide(no)
                )
            }
            SetByte {
                dst, cond, invert, ..
            } => {
                let c = if invert {
                    format!("!({})", self.bool_val(cond))
                } else {
                    self.bool_val(cond)
                };
                format!(
                    "(({} & 0xffffffffffffff00ull) | ({c} ? 1ull : 0ull))",
                    self.wide(dst)
                )
            }
            SetByteCmp64 {
                dst,
                lhs,
                rhs,
                pred,
                invert,
                ..
            } => {
                let p = fmt_cmp_pred(&self.wide(lhs), &self.wide(rhs), 64, pred);
                let c = if invert { format!("!({p})") } else { p };
                format!(
                    "(({} & 0xffffffffffffff00ull) | ({c} ? 1ull : 0ull))",
                    self.wide(dst)
                )
            }
            Address64(va) => {
                if self.ro_strings_used.contains_key(&va) {
                    format!("(uintptr_t)revium_str_{va:x}")
                } else {
                    format!("(uintptr_t){va:#x}ull")
                }
            }
            ReadLe32 { bytes, .. } => format!("{}u", u32::from_le_bytes(bytes)),
            ReadRip32 { va } => {
                let h = self.read_le_helper(32);
                format!("{h}((uintptr_t)&g_{va:x})")
            }
            ReadRip64 { va } => {
                let h = self.read_le_helper(64);
                format!("{h}((uintptr_t)&g_{va:x})")
            }
            WriteRip32 { va, src } => {
                let h = self.store_le_helper(32);
                format!("{h}((uintptr_t)&g_{va:x}, {})", self.word(src))
            }
            WriteRip64 { va, src } => {
                let h = self.store_le_helper(64);
                format!("{h}((uintptr_t)&g_{va:x}, {})", self.wide(src))
            }
            Field32 { base, offset } => {
                let h = self.read_le_helper(32);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a})")
            }
            Field64 { base, offset } => {
                let h = self.read_le_helper(64);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a})")
            }
            NarrowField {
                base,
                offset,
                width,
            } => {
                let h = self.read_le_helper(width.bits() as u8);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a})")
            }
            SignedField {
                base,
                offset,
                width,
            } => {
                let bits = width.bits() as u8;
                let r = self.read_le_helper(bits);
                let sx = self.sign_extend_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{sx}({r}({a}))")
            }
            SignedField32To64 { base, offset } => {
                let r = self.read_le_helper(32);
                let sx = self.use_helper(Helper::SignExtendI64);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{sx}({r}({a}))")
            }
            FieldLoadSignedOff {
                base,
                offset,
                bits,
                signed,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                if signed {
                    let sx = self.sign_extend_helper(bits);
                    format!("{sx}({r}({a}))")
                } else {
                    format!("{r}({a})")
                }
            }
            FieldLoadExt64 {
                base,
                offset,
                bits,
                signed,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                if signed {
                    let sx = self.sign_extend_64_from_helper(bits);
                    format!("{sx}({r}({a}))")
                } else {
                    format!("((uint64_t){r}({a}))")
                }
            }
            WriteField32 {
                base,
                offset,
                source,
            } => {
                let h = self.store_le_helper(32);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a}, {})", self.word(source))
            }
            WriteField64 {
                base,
                offset,
                source,
            } => {
                let h = self.store_le_helper(64);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a}, {})", self.wide(source))
            }
            WriteFieldSignedOff {
                base,
                offset,
                bits,
                src,
            } => {
                let b = bits as u8;
                let h = self.store_le_helper(b);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let val = if b == 64 {
                    self.wide(src)
                } else {
                    self.word(src)
                };
                format!("{h}({a}, {val})")
            }
            FieldWriteNarrow {
                base,
                offset,
                width,
                source,
            } => {
                let h = self.store_le_helper(width.bits() as u8);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a}, {})", self.word(source))
            }
            FieldWriteImm {
                base,
                offset,
                bits,
                imm,
            } => {
                let h = self.store_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                if bits == 64 {
                    format!("{h}({a}, {imm:#x}ull)")
                } else {
                    format!("{h}({a}, {:#x}u)", imm as u32)
                }
            }
            FieldRmw {
                base,
                offset,
                bits,
                op,
                rhs,
                imm,
            } => {
                let r = self.read_le_helper(bits);
                let s = self.store_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let sym = rmw_sym(op);
                let rhs_str = if op == crate::semantics::MemRmwOp::Shr {
                    let mask = if bits == 64 { 63u64 } else { 31u64 };
                    rhs.map(|v| format!("({} & {mask}u)", self.word(v)))
                        .unwrap_or_else(|| format!("{}u", imm & mask))
                } else {
                    rhs.map(|v| {
                        if bits == 64 {
                            self.wide(v)
                        } else {
                            self.word(v)
                        }
                    })
                    .unwrap_or_else(|| {
                        if bits == 64 {
                            format!("{imm:#x}ull")
                        } else {
                            format!("{:#x}u", imm as u32)
                        }
                    })
                };
                format!("{s}({a}, ({r}({a}) {sym} {rhs_str}))")
            }
            FieldEqualImm32 { base, offset, imm } => {
                let r = self.read_le_helper(32);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("({r}({a}) == {imm}u)")
            }
            FieldEqualImm64 { base, offset, imm } => {
                let r = self.read_le_helper(64);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("({r}({a}) == {imm}ull)")
            }
            FieldEqualImmNarrow {
                base,
                offset,
                width,
                imm,
            } => {
                let r = self.read_le_helper(width.bits() as u8);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("({r}({a}) == {imm:#x}u)")
            }
            FieldEqualImmSignedOff {
                base,
                offset,
                bits,
                imm,
            } => {
                let b = bits as u8;
                let r = self.read_le_helper(b);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                if b == 64 {
                    format!("({r}({a}) == {:#x}ull)", imm as u64)
                } else {
                    format!("({r}({a}) == {:#x}u)", imm as u32)
                }
            }
            FieldUnsignedLtImm32 { base, offset, imm } => {
                let r = self.read_le_helper(32);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("({r}({a}) < {imm}u)")
            }
            FieldEqualReg {
                base,
                offset,
                bits,
                reg,
                mem_lhs,
                cmp,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let mem = format!("{r}({a})");
                let rv = match bits {
                    8 => format!("({} & 0xffu)", self.word(reg)),
                    16 => format!("({} & 0xffffu)", self.word(reg)),
                    32 => self.word(reg),
                    _ => self.wide(reg),
                };
                let (lhs, rhs) = if mem_lhs { (mem, rv) } else { (rv, mem) };
                fmt_cmp_pred(&lhs, &rhs, bits, cmp)
            }
            FieldBinOpReg {
                base,
                offset,
                bits,
                op,
                dst,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let dv = if bits == 64 {
                    self.wide(dst)
                } else {
                    self.word(dst)
                };
                let rhs = fmt_rmw_rhs(op, bits, &format!("{r}({a})"));
                format!("({dv} {} {rhs})", rmw_sym(op))
            }
            TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let sfx = if bits == 64 { "ull" } else { "u" };
                let imm_val = if bits == 64 {
                    imm
                } else {
                    u64::from(imm as u32)
                };
                if sign {
                    let sz = if bits == 64 { "0ll" } else { "0" };
                    format!(
                        "(({})({r}({a}) & {imm_val:#x}{sfx}) < {sz})",
                        stype_for_bits(bits)
                    )
                } else {
                    let z = if bits == 64 { "0ull" } else { "0u" };
                    format!("(({r}({a}) & {imm_val:#x}{sfx}) == {z})")
                }
            }
            TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let rv = match bits {
                    8 => format!("({} & 0xffu)", self.word(reg)),
                    16 => format!("({} & 0xffffu)", self.word(reg)),
                    32 => self.word(reg),
                    _ => self.wide(reg),
                };
                if sign {
                    let sz = if bits == 64 { "0ll" } else { "0" };
                    format!("(({})({r}({a}) & {rv}) < {sz})", stype_for_bits(bits))
                } else {
                    let z = if bits == 64 { "0ull" } else { "0u" };
                    format!("(({r}({a}) & {rv}) == {z})")
                }
            }
            IndexedLoad {
                base,
                index,
                scale,
                disp,
                bits,
                signed,
            } => {
                let a = fmt_idx_addr(&self.addr(base), &self.raw(index), scale, disp);
                if signed && bits == 64 {
                    // `movsxd r64, dword ptr [...]` reads 4 bytes, then sign-extends to 64 (M9).
                    let r = self.read_le_helper(32);
                    let sx = self.use_helper(Helper::SignExtendI64);
                    format!("{sx}({r}({a}))")
                } else if signed {
                    let r = self.read_le_helper(bits);
                    let sx = self.sign_extend_helper(bits);
                    format!("{sx}({r}({a}))")
                } else {
                    let r = self.read_le_helper(bits);
                    format!("{r}({a})")
                }
            }
            IndexedStore {
                base,
                index,
                scale,
                disp,
                bits,
                source,
                imm,
            } => {
                let s = self.store_le_helper(bits);
                let a = fmt_idx_addr(&self.addr(base), &self.raw(index), scale, disp);
                let val = source
                    .map(|v| {
                        if bits == 64 {
                            self.wide(v)
                        } else {
                            self.word(v)
                        }
                    })
                    .unwrap_or_else(|| {
                        if bits == 64 {
                            format!("{imm:#x}ull")
                        } else {
                            format!("{:#x}u", imm as u32)
                        }
                    });
                format!("{s}({a}, {val})")
            }
            IndexedEqualImm {
                base,
                index,
                scale,
                disp,
                bits,
                imm,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_idx_addr(&self.addr(base), &self.raw(index), scale, disp);
                if bits == 64 {
                    format!("({r}({a}) == {imm:#x}ull)")
                } else {
                    format!("({r}({a}) == {:#x}u)", imm as u32)
                }
            }
            IndexedEqualReg {
                base,
                index,
                scale,
                disp,
                bits,
                reg,
                mem_lhs,
                cmp,
            } => {
                let r = self.read_le_helper(bits);
                let a = fmt_idx_addr(&self.addr(base), &self.raw(index), scale, disp);
                let mem = format!("{r}({a})");
                let rv = match bits {
                    8 => format!("({} & 0xffu)", self.word(reg)),
                    16 => format!("({} & 0xffffu)", self.word(reg)),
                    32 => self.word(reg),
                    _ => self.wide(reg),
                };
                let (lhs, rhs) = if mem_lhs { (mem, rv) } else { (rv, mem) };
                fmt_cmp_pred(&lhs, &rhs, bits, cmp)
            }
            TableByte {
                index, span, bytes, ..
            } => {
                let mask = (bytes.len() - 1) as u32;
                format!(
                    "((uint32_t)revium_tbl_{:x}[{} & {mask}u])",
                    span.va,
                    self.word(index)
                )
            }
            TableByte16 {
                index, span, bytes, ..
            } => {
                let mask = (bytes.len() - 1) as u32;
                format!(
                    "((uint32_t)revium_tbl_{:x}[{} & {mask}u])",
                    span.va,
                    self.word(index)
                )
            }
            TableWord {
                index,
                span,
                words,
                add,
                ..
            } => {
                let mask = (words.len() - 1) as u32;
                let val = format!("revium_tbl_{:x}[{} & {mask}u]", span.va, self.word(index));
                match add {
                    Some(x) => format!("({} + {val})", self.word(x)),
                    None => val,
                }
            }
            TableWord4 {
                index,
                span,
                words,
                add,
                ..
            } => {
                let mask = (words.len() - 1) as u32;
                let val = format!("revium_tbl_{:x}[{} & {mask}u]", span.va, self.word(index));
                match add {
                    Some(x) => format!("({} + {val})", self.word(x)),
                    None => val,
                }
            }
            StaticTableWord {
                index,
                table_va,
                scale,
                xor_dst,
            } => {
                let r = self.read_le_helper(32);
                let load = format!(
                    "{r}((uintptr_t)({table_va:#x}ull + ({} * {scale}ull)))",
                    self.wide(index)
                );
                match xor_dst {
                    Some(d) => format!("({} ^ {load})", self.word(d)),
                    None => load,
                }
            }
            Store32 { offset, source } => {
                let s = self.store_le_helper(32);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{s}({a}, {})", self.word(source))
            }
            Store64 { offset, source } => {
                let s = self.store_le_helper(64);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{s}({a}, {})", self.wide(source))
            }
            StoreImm32 { offset, value } => {
                let s = self.store_le_helper(32);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{s}({a}, {value}u)")
            }
            StackRmw32 {
                op, offset, rhs, ..
            } => {
                let r = self.read_le_helper(32);
                let s = self.store_le_helper(32);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let val = fmt_rmw_rhs(op, 32, &self.word(rhs));
                format!("{s}({a}, ({r}({a}) {} {val}))", rmw_sym(op))
            }
            StackRmwImm32 {
                op, offset, imm, ..
            } => {
                let r = self.read_le_helper(32);
                let s = self.store_le_helper(32);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let val = fmt_rmw_rhs(op, 32, &format!("{imm:#x}u"));
                format!("{s}({a}, ({r}({a}) {} {val}))", rmw_sym(op))
            }
            StackBinOp32 {
                op, dst, offset, ..
            } => {
                let r = self.read_le_helper(32);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let rhs = fmt_rmw_rhs(op, 32, &format!("{r}({a})"));
                format!("({} {} {rhs})", self.word(dst), rmw_sym(op))
            }
            StackRmw64 {
                offset,
                op,
                rhs,
                imm,
            } => {
                let r = self.read_le_helper(64);
                let s = self.store_le_helper(64);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let raw_val = rhs
                    .map(|v| self.wide(v))
                    .unwrap_or_else(|| format!("{imm:#x}ull"));
                let val = fmt_rmw_rhs(op, 64, &raw_val);
                format!("{s}({a}, ({r}({a}) {} {val}))", rmw_sym(op))
            }
            StackBinOp64 {
                op, dst, offset, ..
            } => {
                let r = self.read_le_helper(64);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let rhs = fmt_rmw_rhs(op, 64, &format!("{r}({a})"));
                format!("({} {} {rhs})", self.wide(dst), rmw_sym(op))
            }
            Reload { offset, width, .. } => {
                use crate::semantics::Width;
                let h = self.use_helper(match width {
                    Width::U8 => Helper::StackReloadU8,
                    Width::I8 => Helper::StackReloadI8,
                    Width::U16 => Helper::StackReloadU16,
                    Width::I16 => Helper::StackReloadI16,
                    Width::Word => Helper::StackReloadU32,
                    Width::Qword => Helper::StackReloadU64,
                });
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{h}({a})")
            }
            ZeroFillField16 { base, offset } => {
                let h = self.use_helper(Helper::ZeroInit16);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a})")
            }
            ZeroFillStack16 { offset } => {
                let h = self.use_helper(Helper::ZeroInit16);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{h}({a})")
            }
            StackAddr { offset } => {
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("(uintptr_t)({a})")
            }
            StoreImm64 { offset, value } => {
                let s = self.store_le_helper(64);
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{s}({a}, {:#x}ull)", value as u64)
            }
            StackLoadBarrier { offset, width, .. } => {
                use crate::semantics::Width;
                let h = self.use_helper(match width {
                    Width::U8 => Helper::StackReloadU8,
                    Width::I8 => Helper::StackReloadI8,
                    Width::U16 => Helper::StackReloadU16,
                    Width::I16 => Helper::StackReloadI16,
                    Width::Word => Helper::StackReloadU32,
                    Width::Qword => Helper::StackReloadU64,
                });
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{h}({a})")
            }
            ReadStackCanary => {
                let h = self.use_helper(Helper::ReadStackCanary);
                format!("{h}()")
            }
            SubStackCanary(v) => {
                let h = self.use_helper(Helper::SubStackCanary);
                format!("{h}({})", self.wide(v))
            }
            XorStackCanary(v) => {
                let h = self.use_helper(Helper::XorStackCanary);
                format!("{h}({})", self.wide(v))
            }
            PushArg { source, imm } => {
                let h = self.use_helper(Helper::PushArg);
                let v = source
                    .map(|u| self.wide(u))
                    .unwrap_or_else(|| format!("{:#x}ull", imm.unwrap_or(0)));
                format!("{h}({v})")
            }
            FloatCopy32(x) => self.f32_val(x),
            FloatCopy64(x) => self.f64_val(x),
            FloatZero32 => "0.0f".into(),
            FloatZero64 => "0.0".into(),
            FloatConst32 { bits, .. } => self.fmt_f32(bits),
            FloatConst64 { bits, .. } => self.fmt_f64(bits),
            FloatBin32(op, lhs, rhs) => {
                let sym = fp_bin_sym(op);
                format!("({} {sym} {})", self.f32_val(lhs), self.f32_val(rhs))
            }
            FloatBin64(op, lhs, rhs) => {
                let sym = fp_bin_sym(op);
                format!("({} {sym} {})", self.f64_val(lhs), self.f64_val(rhs))
            }
            FloatBinConst32 { op, lhs, bits, .. } => {
                let sym = fp_bin_sym(op);
                let rhs = self.fmt_f32(bits);
                format!("({} {sym} {rhs})", self.f32_val(lhs))
            }
            FloatBinConst64 { op, lhs, bits, .. } => {
                let sym = fp_bin_sym(op);
                let rhs = self.fmt_f64(bits);
                format!("({} {sym} {rhs})", self.f64_val(lhs))
            }
            FloatFieldLoad {
                base,
                offset,
                double,
            } => {
                let h = self.use_helper(if double {
                    Helper::ReadF64
                } else {
                    Helper::ReadF32
                });
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                format!("{h}({a})")
            }
            FloatFieldStore {
                base,
                offset,
                source,
                double,
            } => {
                let h = self.use_helper(if double {
                    Helper::StoreF64
                } else {
                    Helper::StoreF32
                });
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let val = if double {
                    self.f64_val(source)
                } else {
                    self.f32_val(source)
                };
                format!("{h}({a}, {val})")
            }
            FloatStoreStack {
                offset,
                source,
                double,
            } => {
                let h = self.use_helper(if double {
                    Helper::StoreF64
                } else {
                    Helper::StoreF32
                });
                let a = fmt_offset("entry_rsp", i64::from(offset));
                let val = if double {
                    self.f64_val(source)
                } else {
                    self.f32_val(source)
                };
                format!("{h}({a}, {val})")
            }
            FloatReloadStack { offset, double, .. } => {
                let h = self.use_helper(if double {
                    Helper::StackReloadF64
                } else {
                    Helper::StackReloadF32
                });
                let a = fmt_offset("entry_rsp", i64::from(offset));
                format!("{h}({a})")
            }
            FloatFromInt {
                src,
                src_wide,
                dst_double,
            } => {
                let dst_ty = if dst_double { "double" } else { "float" };
                let s = if src_wide {
                    format!("(int64_t)({})", self.wide(src))
                } else {
                    format!("(int32_t)({})", self.word(src))
                };
                format!("({dst_ty})({s})")
            }
            FloatTruncToInt {
                src,
                src_double,
                dst_wide,
            } => {
                let h = self.use_helper(match (src_double, dst_wide) {
                    (true, false) => Helper::Cvttsd2si32,
                    (true, true) => Helper::Cvttsd2si64,
                    (false, false) => Helper::Cvttss2si32,
                    (false, true) => Helper::Cvttss2si64,
                });
                let s = if src_double {
                    self.f64_val(src)
                } else {
                    self.f32_val(src)
                };
                format!("{h}({s})")
            }
            FloatConvert { src, dst_double } => {
                if dst_double {
                    format!("(double)({})", self.f32_val(src))
                } else {
                    format!("(float)({})", self.f64_val(src))
                }
            }
            FloatCmp32 { pred, lhs, rhs } => {
                let l = self.f32_val(lhs);
                let r = self.f32_val(rhs);
                self.fmt_fp_pred(pred, &l, &r)
            }
            FloatCmp64 { pred, lhs, rhs } => {
                let l = self.f64_val(lhs);
                let r = self.f64_val(rhs);
                self.fmt_fp_pred(pred, &l, &r)
            }
            FloatCmpConst32 {
                pred, lhs, bits, ..
            } => {
                let l = self.f32_val(lhs);
                let r = self.fmt_f32(bits);
                self.fmt_fp_pred(pred, &l, &r)
            }
            FloatCmpConst64 {
                pred, lhs, bits, ..
            } => {
                let l = self.f64_val(lhs);
                let r = self.fmt_f64(bits);
                self.fmt_fp_pred(pred, &l, &r)
            }
            CallResult {
                target,
                args,
                arg_count,
                ..
            } => {
                let name = self.callee_name_by_va[&target].clone();
                let spec_params = self.callees[&target].params.clone();
                let count = usize::from(arg_count).min(4);
                let mut rendered = Vec::with_capacity(spec_params.len());
                for (i, &pty) in spec_params.iter().enumerate() {
                    let arg = if i < count { args[i] } else { None };
                    rendered.push(match arg {
                        Some(v) => pty.cast_expr(&self.raw(v), self.use_type(v)),
                        None => format!("{} /* clobbered */", pty.zero_lit()),
                    });
                }
                format!("{name}({})", rendered.join(", "))
            }
            AbiCall {
                target,
                args,
                arg_count,
                ..
            } => {
                let name = self.callee_name_by_va[&target].clone();
                let spec_params = self.callees[&target].params.clone();
                let count = usize::from(arg_count).min(6);
                let mut rendered = Vec::with_capacity(spec_params.len());
                for (i, &pty) in spec_params.iter().enumerate() {
                    let arg = if i < count { args[i] } else { None };
                    rendered.push(match arg {
                        Some(v) => pty.cast_expr(&self.raw(v), self.use_type(v)),
                        None => format!("{} /* clobbered */", pty.zero_lit()),
                    });
                }
                format!("{name}({})", rendered.join(", "))
            }
            other => {
                let _ = other;
                unreachable!("only verified SSA expressions enter c_valid")
            }
        }
    }

    fn push_row(&mut self, depth: usize, origins: Vec<Span>, text: impl Into<String>) {
        let mut origins = origins;
        if origins.is_empty() {
            origins.push(Span {
                va: self.root_va,
                file: 0,
                len: 0,
            });
        }
        for s in &origins {
            self.covered_vas.insert(s.va);
        }
        self.rows.push(SourceRow {
            depth,
            origins,
            text: text.into(),
        });
    }

    fn emit_body(&mut self, n: &Node, depth: usize) {
        if let Some(m) = n.marker {
            self.push_row(depth, vec![m], "/* entry marker */");
        }
        for a in &n.body {
            let id = a.output.id;
            if self.plan.dead_absorbed.contains(&id)
                || (self.plan.absorbed.contains(&id) && !self.read_defs.contains(&id))
            {
                continue;
            }
            let op = self.plan.exprs[&id];
            let mut sites = self.plan.evidence[&id].clone();
            if !sites.contains(&a.source) {
                sites.push(a.source);
            }
            sites.sort_unstable_by_key(|s| s.va);
            sites.dedup();
            let rhs = self.render_op(op);
            let is_void_call = match op {
                Op::AbiCall { target, .. } | Op::CallResult { target, .. } => self
                    .callees
                    .get(&target)
                    .is_some_and(|c| c.ret_ty == CType::Void),
                _ => false,
            };
            let call_note = if matches!(op, Op::AbiCall { .. })
                && let Some(ce) = self.call_evidence_by_site.get(&a.source.va)
            {
                let mut tags = Vec::new();
                if ce.tail && ce.forwarded_args_unknown {
                    tags.push("tail_call_forwarded_unknown".to_owned());
                }
                if ce.provenance != "verified_summary" {
                    tags.push(ce.provenance.clone());
                }
                if !ce.observed_int_args.is_empty() {
                    tags.push(format!("int_args=[{}]", ce.observed_int_args.join(",")));
                }
                if !ce.observed_fp_args.is_empty() {
                    tags.push(format!("fp_args=[{}]", ce.observed_fp_args.join(",")));
                }
                if !ce.ambiguous_positional_slots.is_empty() {
                    let s: Vec<String> = ce
                        .ambiguous_positional_slots
                        .iter()
                        .map(|n| n.to_string())
                        .collect();
                    tags.push(format!("ambiguous_win64_slots=[{}]", s.join(",")));
                }
                if ce.fp_return_source != "none" && ce.fp_return_source != "verified_summary" {
                    tags.push(format!("fp_ret={}", ce.fp_return_source));
                }
                if ce.unknown_memory_effects {
                    tags.push("mem=unknown".to_owned());
                }
                if tags.is_empty() {
                    String::new()
                } else {
                    format!(" /* {} */", sanitize_c_comment(&tags.join("; ")))
                }
            } else {
                String::new()
            };
            if op.is_memory_write() || is_void_call {
                let comment = if let Some((Use::Input(slot), off, _)) = op.field_signed()
                    && let Some(ov) = self.overlay.field_override(slot, i64::from(off), self.pe)
                {
                    format!(" /* {} */", ov.raw_spec)
                } else {
                    call_note
                };
                self.push_row(depth, sites, format!("{rhs};{comment}"));
            } else if self.used_defs.contains(&id) {
                let var = self.var_names[&id].clone();
                let target_ty = self.var_types[&id];
                let decl_ty = self.var_decl_tys[&id].clone();
                let cast_rhs = if decl_ty != target_ty.c_name() {
                    format!("({decl_ty})({rhs})")
                } else {
                    rhs
                };
                let comment = self.var_comments.get(&id).map_or_else(
                    || call_note.clone(),
                    |c| format!(" /* overlay: {c} */{call_note}"),
                );
                let barrier_note = if matches!(op, Op::StackLoadBarrier { .. }) {
                    " /* post-barrier stack reload */"
                } else {
                    ""
                };
                self.push_row(
                    depth,
                    sites,
                    format!("{var} = {cast_rhs};{comment}{barrier_note}"),
                );
            } else {
                // Side-effecting or unused expression (e.g., Store32/ReadStackCanary whose binding is never read).
                self.push_row(depth, sites, format!("(void)({rhs});{call_note}"));
            }
        }
        for &site in &n.padding {
            self.covered_vas.insert(site.va);
        }
        for &(site, _, _) in &n.frame {
            self.covered_vas.insert(site.va);
        }
    }

    fn emit_return(&mut self, n: &Node, depth: usize) {
        match n.exit {
            Exit::Return(Some(v)) => {
                let expr = self.ret_ty.cast_expr(&self.raw(v), self.use_type(v));
                self.push_row(depth, vec![n.end], format!("return {expr};"));
            }
            Exit::Return(None) => {
                if self.ret_ty == CType::Void {
                    self.push_row(depth, vec![n.end], "return;");
                } else {
                    self.push_row(
                        depth,
                        vec![n.end],
                        format!("return {}; /* result unknown */", self.ret_ty.zero_lit()),
                    );
                }
            }
            _ => unreachable!(),
        }
    }

    fn emit_trap_or_noreturn(&mut self, n: &Node, depth: usize, comment: &str) {
        let trap = self.use_helper(Helper::Trap);
        self.push_row(depth, vec![n.end], format!("{trap}(); /* {comment} */"));
        if self.ret_ty != CType::Void {
            self.push_row(
                depth,
                vec![n.end],
                format!("return {};", self.ret_ty.zero_lit()),
            );
        }
    }

    fn emit_edge_phis(&mut self, from: u64, to: &Node, site: Span, depth: usize) {
        let phis: Vec<&Phi> = to
            .phis
            .iter()
            .filter(|phi| self.live_phis.contains(&phi.output.id))
            .collect();
        if phis.is_empty() {
            return;
        }
        let stage = phis.len() > 1
            && phis.iter().any(|p| {
                p.incoming
                    .get(&from)
                    .is_some_and(|v| phis.iter().any(|o| *v == Use::Def(o.output.id)))
            });
        if stage {
            for p in &phis {
                if let Some(&v) = p.incoming.get(&from) {
                    self.used_phi_temps.insert(p.output.id);
                    let target_ty = self.var_types[&p.output.id];
                    let rhs = target_ty.cast_expr(&self.raw(v), self.use_type(v));
                    let tmp = self.phi_temps[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{tmp} = {rhs};"));
                }
            }
            for p in &phis {
                if p.incoming.contains_key(&from) {
                    let dst = self.var_names[&p.output.id].clone();
                    let tmp = self.phi_temps[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{dst} = {tmp};"));
                }
            }
        } else {
            for p in &phis {
                if let Some(&v) = p.incoming.get(&from) {
                    let target_ty = self.var_types[&p.output.id];
                    let rhs = target_ty.cast_expr(&self.raw(v), self.use_type(v));
                    let dst = self.var_names[&p.output.id].clone();
                    self.push_row(depth, vec![site], format!("{dst} = {rhs};"));
                }
            }
        }
    }

    fn signature_line(&self) -> String {
        let params = if self.params.is_empty() {
            "void".to_owned()
        } else {
            self.params
                .iter()
                .map(|p| {
                    let c = p
                        .overlay_comment
                        .as_deref()
                        .map_or_else(String::new, |s| format!(" /* overlay: {s} */"));
                    format!("{} {}{c}", p.decl_ty, p.name)
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{} {}({params})", self.ret_ty.c_name(), self.fn_name)
    }

    fn try_emit_single_block(&mut self, p: &Program) -> bool {
        let [n] = p.nodes.as_slice() else {
            return false;
        };
        self.emit_body(n, 1);
        match n.exit {
            Exit::Return(_) => self.emit_return(n, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(n, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(n, 1, "trap"),
            _ => return false,
        }
        true
    }

    fn try_emit_diamond(&mut self, p: &Program) -> bool {
        let [head, a, b, join] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (yes_n, no_n) = if a.start == yes && b.start == no {
            (a, b)
        } else if a.start == no && b.start == yes {
            (b, a)
        } else {
            return false;
        };
        if yes_n.exit != Exit::Next(join.start)
            || no_n.exit != Exit::Next(join.start)
            || !yes_n.phis.is_empty()
            || !no_n.phis.is_empty()
            || !matches!(join.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        let cond = self.bool_val(condition);
        self.push_row(1, vec![head.end], format!("if ({cond}) {{"));
        self.emit_body(yes_n, 2);
        self.emit_edge_phis(yes_n.start, join, yes_n.end, 2);
        self.push_row(1, vec![head.end], "} else {");
        self.emit_body(no_n, 2);
        self.emit_edge_phis(no_n.start, join, no_n.end, 2);
        self.push_row(1, vec![join.end], "}");
        self.emit_body(join, 1);
        match join.exit {
            Exit::Return(_) => self.emit_return(join, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(join, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(join, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    fn try_emit_early_returns(&mut self, p: &Program) -> bool {
        let [head, a, b] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (left, right) = if a.start == yes && b.start == no {
            (a, b)
        } else if a.start == no && b.start == yes {
            (b, a)
        } else {
            return false;
        };
        if !left.phis.is_empty()
            || !right.phis.is_empty()
            || !matches!(left.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
            || !matches!(right.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        let cond = self.bool_val(condition);
        self.push_row(1, vec![head.end], format!("if ({cond}) {{"));
        for (arm, is_yes) in [(left, true), (right, false)] {
            if !is_yes {
                self.push_row(1, vec![head.end], "} else {");
            }
            self.emit_body(arm, 2);
            match arm.exit {
                Exit::Return(_) => self.emit_return(arm, 2),
                Exit::NoReturn => self.emit_trap_or_noreturn(arm, 2, "noreturn"),
                Exit::Trap => self.emit_trap_or_noreturn(arm, 2, "trap"),
                _ => unreachable!(),
            }
        }
        self.push_row(1, vec![right.end], "}");
        true
    }

    fn try_emit_single_arm_if(&mut self, p: &Program) -> bool {
        let [head, body, join] = p.nodes.as_slice() else {
            return false;
        };
        let Exit::If { condition, yes, no } = head.exit else {
            return false;
        };
        let (negate, _then_va) = if yes == body.start && no == join.start {
            (false, yes)
        } else if no == body.start && yes == join.start {
            (true, no)
        } else {
            return false;
        };
        if body.exit != Exit::Next(join.start)
            || !body.phis.is_empty()
            || !matches!(join.exit, Exit::Return(_) | Exit::NoReturn | Exit::Trap)
        {
            return false;
        }
        self.emit_body(head, 1);
        self.emit_edge_phis(head.start, join, head.end, 1);
        let cond = self.bool_val(condition);
        let guard = if negate { format!("!({cond})") } else { cond };
        self.push_row(1, vec![head.end], format!("if ({guard}) {{"));
        self.emit_body(body, 2);
        self.emit_edge_phis(body.start, join, body.end, 2);
        self.push_row(1, vec![body.end], "}");
        self.emit_body(join, 1);
        match join.exit {
            Exit::Return(_) => self.emit_return(join, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(join, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(join, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    fn try_emit_simple_loop(&mut self, p: &Program) -> bool {
        let Some(lp) = p.loop_plan() else {
            return false;
        };
        let hdr = lp.before.unwrap_or(lp.body);
        self.emit_body(lp.entry, 1);
        self.emit_edge_phis(lp.entry.start, hdr, lp.entry.end, 1);
        self.push_row(1, vec![lp.entry.end], "for (;;) {");
        if let Some(before) = lp.before {
            self.emit_body(before, 2);
        }
        self.emit_body(lp.body, 2);
        let cond = self.bool_val(lp.condition);
        let exit_guard = if lp.exit_on_true {
            cond
        } else {
            format!("!({cond})")
        };
        self.push_row(2, vec![lp.body.end], format!("if ({exit_guard}) {{"));
        self.emit_edge_phis(lp.body.start, lp.tail, lp.body.end, 3);
        self.push_row(3, vec![lp.body.end], "break;");
        self.push_row(2, vec![lp.body.end], "}");
        if let Some(after) = lp.after {
            self.emit_body(after, 2);
        }
        let latch = lp.after.unwrap_or(lp.body);
        self.emit_edge_phis(latch.start, hdr, latch.end, 2);
        self.push_row(1, vec![latch.end], "}");
        self.emit_body(lp.tail, 1);
        match lp.tail.exit {
            Exit::Return(_) => self.emit_return(lp.tail, 1),
            Exit::NoReturn => self.emit_trap_or_noreturn(lp.tail, 1, "noreturn"),
            Exit::Trap => self.emit_trap_or_noreturn(lp.tail, 1, "trap"),
            _ => unreachable!(),
        }
        true
    }

    fn emit_explicit_cfg(&mut self, p: &Program) {
        let by_va: Map<u64, &Node> = p.nodes.iter().map(|n| (n.start, n)).collect();
        // Only emit labels for blocks actually jumped to by a `goto` to avoid `-Wunused-label`.
        let mut targets = Set::new();
        for (idx, n) in p.nodes.iter().enumerate() {
            let next_block = p.nodes.get(idx + 1).map(|m| m.start);
            match &n.exit {
                Exit::Next(to) => {
                    if Some(*to) != next_block {
                        targets.insert(*to);
                    }
                }
                Exit::If { yes, no, .. } => {
                    targets.insert(*yes);
                    targets.insert(*no);
                }
                Exit::Switch { default, cases, .. } => {
                    targets.insert(*default);
                    for &(_, t) in cases {
                        targets.insert(t);
                    }
                }
                Exit::Return(_) | Exit::NoReturn | Exit::Trap => {}
            }
        }
        self.label_targets = targets.clone();

        for (idx, n) in p.nodes.iter().enumerate() {
            let need_label = targets.contains(&n.start);
            if need_label {
                self.push_row(0, vec![first_span(n)], format!("block_{:x}:", n.start));
            }
            let body_start = self.rows.len();
            self.emit_body(n, 1);
            let next_block = p.nodes.get(idx + 1).map(|m| m.start);
            match &n.exit {
                Exit::Return(_) => self.emit_return(n, 1),
                Exit::NoReturn => self.emit_trap_or_noreturn(n, 1, "noreturn"),
                Exit::Trap => self.emit_trap_or_noreturn(n, 1, "trap"),
                Exit::Next(to) => {
                    if let Some(dst) = by_va.get(to) {
                        self.emit_edge_phis(n.start, dst, n.end, 1);
                    }
                    if Some(*to) != next_block {
                        self.push_row(1, vec![n.end], format!("goto block_{to:x};"));
                    } else if need_label && self.rows.len() == body_start {
                        self.push_row(1, vec![n.end], ";");
                    }
                }
                Exit::If { condition, yes, no } => {
                    let cond = self.bool_val(*condition);
                    self.push_row(1, vec![n.end], format!("if ({cond}) {{"));
                    if let Some(dst) = by_va.get(yes) {
                        self.emit_edge_phis(n.start, dst, n.end, 2);
                    }
                    self.push_row(2, vec![n.end], format!("goto block_{yes:x};"));
                    self.push_row(1, vec![n.end], "} else {");
                    if let Some(dst) = by_va.get(no) {
                        self.emit_edge_phis(n.start, dst, n.end, 2);
                    }
                    self.push_row(2, vec![n.end], format!("goto block_{no:x};"));
                    self.push_row(1, vec![n.end], "}");
                }
                Exit::Switch {
                    selector,
                    default,
                    cases,
                    source,
                    ..
                } => {
                    let sel = self.word(*selector);
                    self.push_row(1, vec![*source], format!("switch ({sel}) {{"));
                    let mut by_target: Map<u64, Vec<u32>> = Map::new();
                    let mut target_order = Vec::new();
                    for &(val, target) in cases {
                        if !by_target.contains_key(&target) {
                            target_order.push(target);
                        }
                        by_target.entry(target).or_default().push(val);
                    }
                    let default_in_cases = by_target.contains_key(default);
                    for target in target_order {
                        for val in &by_target[&target] {
                            self.push_row(2, vec![*source], format!("case {val}u:"));
                        }
                        if target == *default {
                            self.push_row(2, vec![*source], "default:");
                        }
                        self.push_row(2, vec![*source], "{");
                        if let Some(dst) = by_va.get(&target) {
                            self.emit_edge_phis(n.start, dst, *source, 3);
                        }
                        self.push_row(3, vec![*source], format!("goto block_{target:x};"));
                        self.push_row(2, vec![*source], "}");
                    }
                    if !default_in_cases {
                        self.push_row(2, vec![*source], "default: {");
                        if let Some(dst) = by_va.get(default) {
                            self.emit_edge_phis(n.start, dst, *source, 3);
                        }
                        self.push_row(3, vec![*source], format!("goto block_{default:x};"));
                        self.push_row(2, vec![*source], "}");
                    }
                    self.push_row(1, vec![*source], "}");
                }
            }
            // C99 §6.8.1 guarantee: a label is always followed by a statement.
            if need_label && self.rows.len() == body_start {
                self.push_row(1, vec![n.end], ";");
            }
        }
    }

    fn emit(&mut self, p: &Program) -> Result<CValidOutput> {
        let sig = self.signature_line();
        let entry_span = first_span(&p.nodes[0]);
        let exit_span = p.nodes.last().unwrap().end;

        // Emit body rows into a temporary buffer so we know every helper/header/stack
        // requirement before assembling the final TU header, AND so we can hoist all
        // actually-used locals to function scope.
        let mut body_rows = Vec::new();
        std::mem::swap(&mut self.rows, &mut body_rows);

        if !(self.try_emit_single_block(p)
            || self.try_emit_diamond(p)
            || self.try_emit_early_returns(p)
            || self.try_emit_single_arm_if(p)
            || self.try_emit_simple_loop(p))
        {
            self.emit_explicit_cfg(p);
        }

        // Record any modeled VA not yet attached to a row (e.g., absorbed pure ops)
        // on the first body row or exit row so provenance is 100% complete.
        let mut missing_spans = Vec::new();
        for n in &p.nodes {
            if let Some(m) = n.marker
                && !self.covered_vas.contains(&m.va)
            {
                missing_spans.push(m);
            }
            for a in &n.body {
                if !self.covered_vas.contains(&a.source.va) {
                    missing_spans.push(a.source);
                }
            }
            if !self.covered_vas.contains(&n.end.va) {
                missing_spans.push(n.end);
            }
        }
        missing_spans.sort_unstable_by_key(|s| s.va);
        missing_spans.dedup_by_key(|s| s.va);

        let emitted_body = std::mem::take(&mut self.rows);

        // Build final `rows`: signature + hoisted decls + body + closing brace.
        self.push_row(0, vec![entry_span], format!("{sig} {{"));

        // Unused parameter silencers (`-Wunused-parameter`).
        for p_spec in self.params.clone() {
            if !p_spec.used {
                self.push_row(1, vec![entry_span], format!("(void){};", p_spec.name));
            }
        }

        // Local stack backing buffer when any stack op is emitted (bounded, S6).
        if self.has_stack_ops {
            let base_raw = 0i64
                .saturating_sub(self.stack_min_off)
                .max(0)
                .saturating_add(16);
            let base_off = (base_raw.saturating_add(15) / 16).saturating_mul(16);
            let size_raw = base_off
                .saturating_add(self.stack_max_off.max(0))
                .saturating_add(32);
            let frame_size = size_raw.max(512);
            ensure!(
                frame_size <= MAX_C_VALID_STACK_BYTES,
                "c_valid stack frame extent ({frame_size} bytes) exceeds {MAX_C_VALID_STACK_BYTES}-byte limit"
            );
            self.push_row(
                1,
                vec![entry_span],
                format!("uint8_t revium_stack[{frame_size}] = {{0}};"),
            );
            self.push_row(
                1,
                vec![entry_span],
                format!("uintptr_t entry_rsp = (uintptr_t)(revium_stack + {base_off});"),
            );
        }

        // Hoist ALL used locals to function scope (zero C99 §6.8.1 or scope-escape issues).
        let mut decl_ids: Vec<usize> = self.used_defs.iter().copied().collect();
        decl_ids.sort_unstable();
        for id in decl_ids {
            let var = self.var_names[&id].clone();
            let decl_ty = self.var_decl_tys[&id].clone();
            let base_ty = self.var_types[&id];
            let init = if decl_ty == base_ty.c_name() {
                base_ty.zero_lit().to_owned()
            } else {
                format!("({decl_ty})0")
            };
            self.push_row(1, vec![entry_span], format!("{decl_ty} {var} = {init};"));
        }

        // Hoist staged phi temporaries actually emitted via explicit tracking (S2).
        let phi_tmp_list: Vec<(usize, String)> = self
            .used_phi_temps
            .iter()
            .filter_map(|id| self.phi_temps.get(id).map(|name| (*id, name.clone())))
            .collect();
        for (id, tmp) in phi_tmp_list {
            let ty = self.var_types[&id];
            self.push_row(
                1,
                vec![entry_span],
                format!("{} {tmp} = {};", ty.c_name(), ty.zero_lit()),
            );
        }

        // Append emitted body rows.
        self.rows.extend(emitted_body);

        // Attach any remaining absorbed spans onto closing `}` row so 100% of
        // modeled instruction VAs are linked without altering code text.
        let mut close_origins = vec![exit_span];
        for s in missing_spans {
            if !close_origins.iter().any(|o| o.va == s.va) {
                close_origins.push(s);
            }
        }
        self.push_row(0, close_origins, "}");

        // Assemble minimal self-contained C99 translation unit (`source`).
        let mut src = String::new();
        src.push_str("#include <stdint.h>\n");
        if self.needs_stdbool {
            src.push_str("#include <stdbool.h>\n");
        }
        if self.needs_stddef {
            src.push_str("#include <stddef.h>\n");
        }
        if self.needs_string {
            src.push_str("#include <string.h>\n");
        }
        if self.needs_math {
            src.push_str("#include <math.h>\n");
        }
        src.push('\n');

        let mut helper_names = Vec::new();
        let mut emitted_canary_extern = false;
        for &h in &self.helpers {
            helper_names.push(h.name().to_owned());
            let def = h.definition();
            if matches!(
                h,
                Helper::ReadStackCanary | Helper::SubStackCanary | Helper::XorStackCanary
            ) {
                if emitted_canary_extern {
                    if let Some((_, rest)) = def.split_once('\n') {
                        src.push_str(rest);
                        src.push('\n');
                        continue;
                    }
                } else {
                    emitted_canary_extern = true;
                }
            }
            src.push_str(def);
            src.push('\n');
        }
        if !self.helpers.is_empty() {
            src.push('\n');
        }

        // Emit read-only string constants.
        for (&va, s) in &self.ro_strings_used {
            src.push_str(&format!(
                "static const char revium_str_{va:x}[] = {};\n",
                c99_escape_bytes(s)
            ));
        }
        if !self.ro_strings_used.is_empty() {
            src.push('\n');
        }

        // Emit verified static lookup tables (M12).
        for (&va, tbl) in &self.static_tables {
            match tbl {
                StaticTable::Bytes(bs) => {
                    let elems = bs
                        .iter()
                        .map(|b| format!("{b:#x}u"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    src.push_str(&format!(
                        "static const uint8_t revium_tbl_{va:x}[] = {{ {elems} }};\n"
                    ));
                }
                StaticTable::Words(ws) => {
                    let elems = ws
                        .iter()
                        .map(|w| format!("{w:#x}u"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    src.push_str(&format!(
                        "static const uint32_t revium_tbl_{va:x}[] = {{ {elems} }};\n"
                    ));
                }
            }
        }
        if !self.static_tables.is_empty() {
            src.push('\n');
        }

        // Emit extern RIP-relative globals.
        let mut synthetic_decls = Vec::new();
        let mut assumptions = Vec::new();
        let forwarded_tail_call = self.return_evidence.kind
            == ReturnContractKind::TailCallForwardedUnknown
            || self
                .call_evidence
                .iter()
                .any(|c| c.tail && c.forwarded_args_unknown);

        let mut globals_src = String::new();
        for (&va, &gty) in &self.globals {
            let gname = format!("g_{va:x}");
            let decl = format!("extern {} {gname};", gty.c_name());
            globals_src.push_str(
                "/* synthetic global declaration: ABI-assumed type, unverified source signature */\n",
            );
            globals_src.push_str(&decl);
            globals_src.push('\n');
            synthetic_decls.push(CValidSyntheticDecl {
                c_name: gname,
                original_name: None,
                va: Some(va),
                kind: "extern_global".to_owned(),
                provenance: "rip_relative_global".to_owned(),
                assumed_signature: decl,
                reason: "External global inferred from RIP-relative access; source type unverified"
                    .to_owned(),
            });
        }
        if !self.globals.is_empty() {
            globals_src.push('\n');
        }

        // Emit extern callee prototypes (skip matching self-recursive call, S1).
        let mut callee_list = Vec::new();
        let mut callees_src = String::new();
        for spec in self.callees.values() {
            if self.self_recursive_va == Some(spec.va) {
                continue;
            }
            let pstr = if spec.params.is_empty() {
                "void".to_owned()
            } else {
                spec.params
                    .iter()
                    .map(|t| t.c_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let sig_decl = format!("{} {}({pstr})", spec.ret_ty.c_name(), spec.name);
            let prov_str = super::super::assumptions::provenance_str(spec.provenance);
            let is_renamed_stdlib = spec
                .original_name
                .as_deref()
                .is_some_and(|orig| orig != spec.name);
            let (kind, reason) = if is_renamed_stdlib {
                let orig = spec.original_name.as_deref().unwrap_or("");
                let stripped = orig.strip_suffix("@plt").unwrap_or(orig);
                let orig_safe = sanitize_c_comment(orig);
                if overlay::is_c99_keyword_or_reserved(stripped) {
                    (
                        "renamed_stdlib_import",
                        format!(
                            "Renamed from import \"{orig_safe}\" to {} to avoid C standard library collision; ABI-assumed prototype, unverified source signature",
                            spec.name
                        ),
                    )
                } else {
                    (
                        "sanitized_import",
                        format!(
                            "Sanitized/deduplicated import identifier from \"{orig_safe}\" to {}; ABI-assumed prototype, unverified source signature",
                            spec.name
                        ),
                    )
                }
            } else if spec.tail
                && spec.provenance != crate::semantics::ir::CallProvenance::VerifiedSummary
            {
                (
                    "extern_callee",
                    format!(
                        "Synthetic prototype for tail-call target {:#x} ({prov_str}); forwarded arguments and return contract unknown",
                        spec.va
                    ),
                )
            } else {
                (
                    "extern_callee",
                    format!(
                        "Synthetic prototype for {:#x} ({prov_str}); ABI-assumed, unverified source signature",
                        spec.va
                    ),
                )
            };
            callees_src.push_str(&format!(
                "/* synthetic prototype: {} */\n",
                sanitize_c_comment(&reason)
            ));
            callees_src.push_str(&format!("extern {sig_decl};\n"));
            synthetic_decls.push(CValidSyntheticDecl {
                c_name: spec.name.clone(),
                original_name: spec.original_name.clone(),
                va: Some(spec.va),
                kind: kind.to_owned(),
                provenance: prov_str.to_owned(),
                assumed_signature: sig_decl,
                reason,
            });
            callee_list.push(CValidCallee {
                name: spec.name.clone(),
                va: spec.va,
            });
        }
        if !callee_list.is_empty() {
            callees_src.push('\n');
        }

        // Collect human-readable disclosure assumptions.
        match self.return_evidence.kind {
            ReturnContractKind::TailCallForwardedUnknown => {
                assumptions.push(self.return_evidence.detail.clone());
            }
            ReturnContractKind::ObservedExitRegUnverified
            | ReturnContractKind::ObservedFpExitUnverified
            | ReturnContractKind::MixedOrUnknown => {
                assumptions.push(self.return_evidence.detail.clone());
            }
            ReturnContractKind::ObservedVoidNoExitWrite
            | ReturnContractKind::VerifiedSummary
            | ReturnContractKind::ImportedSignature => {}
        }
        for ce in &self.call_evidence {
            if ce.tail && ce.forwarded_args_unknown {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} is an unverified tail-call; forwarded arguments and return contract are unknown",
                    ce.site, ce.target
                ));
            }
            if !ce.ambiguous_positional_slots.is_empty() {
                for &slot in &ce.ambiguous_positional_slots {
                    let gpr = match slot {
                        0 => "rcx",
                        1 => "rdx",
                        2 => "r8",
                        _ => "r9",
                    };
                    assumptions.push(format!(
                        "Win64 call at {:#x} -> {:#x} slot {slot} is ambiguous between {gpr} and xmm{slot}",
                        ce.site, ce.target
                    ));
                }
            }
            if ce.fp_return_source.starts_with("inferred_") {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} FP return type inferred ({})",
                    ce.site, ce.target, ce.fp_return_source
                ));
            }
            if ce.provenance != "verified_summary" {
                assumptions.push(format!(
                    "Call at {:#x} -> {:#x} uses {} with assumed volatile clobbers and unknown memory effects",
                    ce.site, ce.target, ce.provenance
                ));
            }
        }
        for sd in &synthetic_decls {
            if sd.kind == "renamed_stdlib_import" {
                assumptions.push(sd.reason.clone());
            }
        }

        if self.has_stack_escape_or_barrier {
            assumptions.push(
                "stack memory: address-taken objects or post-barrier reloads present; disjoint non-escaped objects assume C object separation"
                    .to_owned(),
            );
        }

        let is_reconstruction = forwarded_tail_call
            || self.has_stack_escape_or_barrier
            || !synthetic_decls.is_empty()
            || !assumptions.is_empty()
            || matches!(
                self.return_evidence.kind,
                ReturnContractKind::ObservedExitRegUnverified
                    | ReturnContractKind::ObservedFpExitUnverified
                    | ReturnContractKind::TailCallForwardedUnknown
                    | ReturnContractKind::MixedOrUnknown
            )
            || self.call_evidence.iter().any(|c| {
                c.provenance != "verified_summary"
                    || c.unknown_memory_effects
                    || c.forwarded_args_unknown
                    || !c.ambiguous_positional_slots.is_empty()
                    || c.fp_return_source.starts_with("inferred_")
            });

        // Assemble final TU with reconstruction banner & return qualification comments.
        let mut final_src = String::new();
        if is_reconstruction {
            let abi_label = if self.pe {
                "Windows x64"
            } else {
                "System V AMD64"
            };
            final_src.push_str(&format!(
                "/* Revium C99 reconstruction — NOT proven original source. ABI: {abi_label}. */\n\n"
            ));
        }
        final_src.push_str(&src);
        final_src.push_str(&globals_src);
        final_src.push_str(&callees_src);
        match self.return_evidence.kind {
            ReturnContractKind::TailCallForwardedUnknown => {
                final_src.push_str(&format!(
                    "/* Return contract & params unknown: {} */\n",
                    sanitize_c_comment(&self.return_evidence.detail)
                ));
            }
            ReturnContractKind::ObservedExitRegUnverified
            | ReturnContractKind::ObservedFpExitUnverified
            | ReturnContractKind::MixedOrUnknown => {
                final_src.push_str(&format!(
                    "/* Unverified return contract: {} */\n",
                    sanitize_c_comment(&self.return_evidence.detail)
                ));
            }
            ReturnContractKind::ObservedVoidNoExitWrite
            | ReturnContractKind::VerifiedSummary
            | ReturnContractKind::ImportedSignature => {}
        }

        // Append function rows verbatim.
        for row in &self.rows {
            final_src.push_str(&"    ".repeat(row.depth));
            final_src.push_str(&row.text);
            final_src.push('\n');
        }

        Ok(CValidOutput {
            signature: sig,
            source: final_src,
            rows: std::mem::take(&mut self.rows),
            helpers: helper_names,
            callees: callee_list,
            is_reconstruction,
            forwarded_tail_call,
            return_evidence: self.return_evidence.clone(),
            call_evidence: self.call_evidence.clone(),
            synthetic_decls,
            assumptions,
        })
    }
}

fn fp_bin_sym(op: crate::semantics::FloatBinOp) -> &'static str {
    use crate::semantics::FloatBinOp::*;
    match op {
        Add => "+",
        Sub => "-",
        Mul => "*",
        Div => "/",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Image;
    use crate::semantics::support::preview::arithmetic;

    fn ready(pe: bool, code: &[u8]) -> Program {
        let bytes = arithmetic(pe, code);
        let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
        match report.flow {
            Flow::Ready(p) => p,
            Flow::Partial(r) => panic!("expected Ready, got Partial: {r}"),
        }
    }

    #[test]
    fn positional_gap_param_filled_and_sanitized_overlay() {
        // mov eax, edx; ret (SysV: arg3 = rdx, gaps arg1/arg2 must be emitted!)
        let p = ready(false, &[0x89, 0xd0, 0xc3]);
        let mut ov = AnalystOverlay::default();
        ov.labels.insert(p.nodes[0].start, "bad-name".into());
        let out = p.c_valid_with_overlay(false, &ov).unwrap();
        assert_eq!(
            out.signature,
            "uint32_t bad_name(uint32_t arg1, uint32_t arg2, uint32_t arg3)"
        );
        assert!(out.source.contains("(void)arg1;"), "{}", out.source);
        assert!(out.source.contains("(void)arg2;"), "{}", out.source);
        assert!(!out.source.contains("unknown "), "{}", out.source);
    }

    #[test]
    fn c99_string_escaping_breaks_trigraphs_and_control_bytes() {
        assert_eq!(c99_escape_bytes("a\0b??/c"), "\"a\\000b?\\?/c\"");
        assert_eq!(c99_escape_bytes("x\n\t\"\\"), "\"x\\n\\t\\\"\\\\\"");
    }

    #[test]
    fn overlay_keyword_and_reserved_prefix_sanitization() {
        let mut ov = AnalystOverlay::default();
        ov.labels.insert(0x401000, "register".into());
        ov.labels.insert(0x401100, "__evil".into());
        ov.labels.insert(0x401200, "_Bool".into());
        ov.labels.insert(0x401300, "_Upper".into());
        ov.labels.insert(0x401400, "read_le32".into());
        ov.labels.insert(0x401500, "_helper".into());
        ov.labels.insert(0x401600, "strlen".into());
        ov.labels.insert(0x401700, "isnan".into());
        assert_eq!(ov.c99_function_name(0x401000), "register_ov");
        assert_eq!(ov.c99_function_name(0x401100), "r___evil");
        assert_eq!(ov.c99_function_name(0x401200), "r__Bool");
        assert_eq!(ov.c99_function_name(0x401300), "r__Upper");
        assert_eq!(ov.c99_function_name(0x401400), "read_le32_ov");
        // S4: file-scope leading single underscore guarded per C99 §7.1.3.
        assert_eq!(ov.c99_function_name(0x401500), "r__helper");
        // M11: <string.h> and <math.h> stdlib names guarded.
        assert_eq!(ov.c99_function_name(0x401600), "strlen_ov");
        assert_eq!(ov.c99_function_name(0x401700), "isnan_ov");
    }

    #[test]
    fn m9_indexed_load_movsxd_reads_4_bytes_and_sign_extends() {
        let sp = Span {
            va: 0x402000,
            file: 0x2000,
            len: 4,
        };
        let p = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x402000,
                dominators: Set::from([0x402000]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Wide64,
                        slot: Slot(0),
                    },
                    source: sp,
                    expr: Op::IndexedLoad {
                        base: Use::Input(Slot(7)),
                        index: Use::Input(Slot(1)),
                        scale: 4,
                        disp: 0,
                        bits: 64,
                        signed: true,
                    },
                }],
                exit: Exit::Return(Some(Use::Def(0))),
                end: Span {
                    va: 0x402004,
                    file: 0x2004,
                    len: 1,
                },
            }],
        };
        let out = p.c_valid(false).unwrap();
        assert!(
            out.source.contains("sign_extend_i64(read_le32("),
            "{}",
            out.source
        );
        assert!(!out.source.contains("read_le64("), "{}", out.source);
    }

    #[test]
    fn m10_incompatible_overlay_scalar_type_stays_comment_only() {
        // mov eax, [rdi+4]; ret
        let p = ready(false, &[0x8b, 0x47, 0x04, 0xc3]);
        let mut ov = AnalystOverlay::default();
        ov.type_decisions
            .push(crate::semantics::AnalystTypeDecision {
                target: "param:rdi".into(),
                spec: "float ptr_f".into(),
            });
        ov.type_decisions
            .push(crate::semantics::AnalystTypeDecision {
                target: "field:rdi:+0x4".into(),
                spec: "bool flag_val".into(),
            });
        let out = p.c_valid_with_overlay(false, &ov).unwrap();
        assert!(
            out.signature.contains("uintptr_t ptr_f"),
            "{}",
            out.signature
        );
        assert!(
            out.signature.contains("/* overlay: float ptr_f */"),
            "{}",
            out.signature
        );
        assert!(out.source.contains("uint32_t flag_val"), "{}", out.source);
        assert!(
            out.source.contains("/* overlay: bool flag_val */"),
            "{}",
            out.source
        );
    }

    #[test]
    fn m11_m12_s1_s5_s6_regressions() {
        let sp = |va: u64, len: u8| Span { va, file: va, len };
        let p = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x402000,
                dominators: Set::from([0x402000]),
                phis: vec![],
                body: vec![
                    Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: Slot(0),
                        },
                        source: sp(0x402000, 6),
                        expr: Op::ReadLe32 {
                            span: sp(0x403000, 4),
                            bytes: 42u32.to_le_bytes(),
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 1,
                            ty: Type::Word32,
                            slot: Slot(1),
                        },
                        source: sp(0x402006, 4),
                        expr: Op::ReadRip32 { va: 0x404000 },
                    },
                    Assign {
                        output: Binding {
                            id: 2,
                            ty: Type::Bool,
                            slot: Slot(16),
                        },
                        source: sp(0x40200a, 6),
                        expr: Op::SignedLtImmediate(Use::Def(0), i32::MIN as u32),
                    },
                    Assign {
                        output: Binding {
                            id: 3,
                            ty: Type::Word32,
                            slot: Slot(0),
                        },
                        source: sp(0x402010, 4),
                        expr: Op::Add32(Use::Def(0), Use::Def(1)),
                    },
                ],
                exit: Exit::Return(Some(Use::Def(3))),
                end: sp(0x402014, 1),
            }],
        };
        let mut ov = AnalystOverlay::default();
        // Attempt to collide root function name with `extern uint32_t g_404000;`.
        ov.labels.insert(0x402000, "g_404000".into());
        let out = p.c_valid_with_overlay(false, &ov).unwrap();
        // M11: global name reserved before function name.
        assert!(
            out.source.contains("extern uint32_t g_404000;"),
            "{}",
            out.source
        );
        assert!(out.signature.contains("g_404000_2("), "{}", out.signature);
        // M12: ReadLe32 emits verified constant, never raw VA deref.
        assert!(out.source.contains("42u"), "{}", out.source);
        assert!(
            !out.source.contains("read_le32((uintptr_t)0x403000ull)"),
            "{}",
            out.source
        );
        // S5: i32::MIN emitted safely without unsigned cast.
        assert!(
            out.source.contains("(-2147483647 - 1)") || !out.source.contains("2147483648u"),
            "{}",
            out.source
        );

        // S1: self-recursive call reuses fn_name without emitting duplicate extern.
        let rec = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x405000,
                dominators: Set::from([0x405000]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: sp(0x405000, 5),
                    expr: Op::CallResult {
                        target: 0x405000,
                        args: [Some(Use::Input(Slot(7))), None, None, None],
                        arg_count: 1,
                        wide_args: 0,
                        wide_return: false,
                        clobbered_mask: 0,
                    },
                }],
                exit: Exit::Return(Some(Use::Def(0))),
                end: sp(0x405005, 1),
            }],
        };
        let rec_out = rec.c_valid(false).unwrap();
        assert!(rec_out.callees.is_empty(), "{:?}", rec_out.callees);
        assert!(
            !rec_out.source.contains("extern uint32_t sub_405000"),
            "{}",
            rec_out.source
        );
        assert!(
            rec_out.source.contains("sub_405000(arg1)"),
            "{}",
            rec_out.source
        );

        // S6: extreme stack frame extent fails closed instead of overflowing / emitting huge array.
        let huge = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x406000,
                dominators: Set::from([0x406000]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: sp(0x406000, 4),
                    expr: Op::StoreImm32 {
                        offset: -200_000,
                        value: 1,
                    },
                }],
                exit: Exit::Return(None),
                end: sp(0x406004, 1),
            }],
        };
        assert!(huge.c_valid(false).is_err());

        // M12: Shr masking on StackBinOp32 / StackRmwImm32.
        let slot_m8 = crate::semantics::stack::slot(-8).unwrap();
        let shr = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x407000,
                dominators: Set::from([0x407000]),
                phis: vec![],
                body: vec![
                    Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: slot_m8,
                        },
                        source: sp(0x407000, 4),
                        expr: Op::Store32 {
                            offset: -8,
                            source: Use::Input(Slot(7)),
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 1,
                            ty: Type::Word32,
                            slot: slot_m8,
                        },
                        source: sp(0x407004, 4),
                        expr: Op::StackRmwImm32 {
                            op: crate::semantics::MemRmwOp::Shr,
                            offset: -8,
                            prev: Use::Def(0),
                            imm: 33,
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 2,
                            ty: Type::Word32,
                            slot: Slot(0),
                        },
                        source: sp(0x407008, 4),
                        expr: Op::StackBinOp32 {
                            op: crate::semantics::MemRmwOp::Shr,
                            dst: Use::Input(Slot(6)),
                            offset: -8,
                            source: Use::Def(1),
                        },
                    },
                ],
                exit: Exit::Return(Some(Use::Def(2))),
                end: sp(0x40700c, 1),
            }],
        };
        let shr_out = shr.c_valid(false).unwrap();
        assert!(shr_out.source.contains("& 31u)"), "{}", shr_out.source);
    }

    #[test]
    fn c_valid_loop_and_branch_cover_all_instruction_spans() {
        // Post-test sum loop: mov eax, edi; xor ecx, ecx; loop: add eax, ecx; add ecx, 1; cmp ecx, esi; jne loop; ret
        let code = [
            0x89, 0xf8, 0x31, 0xc9, 0x01, 0xc8, 0x83, 0xc1, 0x01, 0x39, 0xf1, 0x75, 0xf7, 0xc3,
        ];
        let p = ready(false, &code);
        let out = p.c_valid(false).unwrap();
        assert!(out.source.contains("for (;;) {"), "{}", out.source);
        assert!(!out.source.contains("phi("), "{}", out.source);
        let linked: Set<u64> = out
            .rows
            .iter()
            .flat_map(|r| r.origins.iter().map(|s| s.va))
            .collect();
        for n in &p.nodes {
            for a in &n.body {
                assert!(
                    linked.contains(&a.source.va),
                    "missing span {:#x}",
                    a.source.va
                );
            }
            assert!(linked.contains(&n.end.va), "missing exit {:#x}", n.end.va);
        }
    }
}
