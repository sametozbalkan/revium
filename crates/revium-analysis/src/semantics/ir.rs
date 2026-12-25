//! Block-local, fixed-width value flow. No implicit memory or flag propagation.
use serde::{Deserialize, Serialize};

/// A slot in the incoming register file. Only the frontend assigns machine names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot(pub u8);

pub(super) const ZF: Slot = Slot(16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Value {
    Input(Slot),
    Definition(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub va: u64,
    pub file: u64,
    pub len: u8,
}

impl Span {
    pub fn slice(self, source: &[u8]) -> Option<&[u8]> {
        if self.len == 0 {
            return None;
        }
        let start = usize::try_from(self.file).ok()?;
        source.get(start..start.checked_add(self.len as usize)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stop {
    Unsupported,
    Prefix,
    MissingBytes,
    UnknownFlags,
    AmbiguousCode,
    UnknownStack,
    MemoryConflict,
    UnknownRemainder,
}

/// Provenance of a call lowered into a `Program`.
/// Strictly separates machine-verified summaries from ABI-contract calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallProvenance {
    VerifiedSummary,
    ExternalAbiImport,
    UnverifiedInternalAbi,
}

/// Fixed-capacity `Copy` UTF-8 symbol name (serialized as a plain JSON string).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CallSymbol {
    len: u8,
    bytes: [u8; 64],
}

impl CallSymbol {
    pub fn new(name: &str) -> Self {
        let mut bytes = [0u8; 64];
        let mut len = name.len().min(64);
        while len > 0 && !name.is_char_boundary(len) {
            len -= 1;
        }
        bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }
}

impl std::fmt::Debug for CallSymbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl Serialize for CallSymbol {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CallSymbol {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(&s))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemRmwOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Shr,
}

/// Canonical relational predicate derived from x86-64 integer comparison flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpPred {
    #[default]
    Eq,
    SignedLt,
    SignedLe,
    UnsignedLt,
    UnsignedLe,
    /// `SF == 1` after `cmp lhs, rhs` (i.e. `(intN_t)(lhs - rhs) < 0`).
    SubSignNeg,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

/// Scalar floating-point value width used in R4.18.6 `Op::AbiCall` and `flow::Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FpType {
    Float32,
    Float64,
}

/// Scalar IEEE-754 floating-point binary arithmetic operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloatBinOp {
    Add,
    Sub,
    Mul,
    Div,
}

/// IEEE-754 floating-point comparison predicate derived from `ucomiss`/`ucomisd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatPred {
    Gt,
    Ge,
    LtOrUnordered,
    LeOrUnordered,
    EqOrUnordered,
    NeOrOrdered,
    Unordered,
    Ordered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Narrow {
    Byte,
    Half,
}

impl Narrow {
    pub fn bits(self) -> u32 {
        match self {
            Self::Byte => 8,
            Self::Half => 16,
        }
    }
    pub fn mask(self) -> u32 {
        (1 << self.bits()) - 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op<T> {
    ZeroExtend(T, Narrow),
    SignExtend(T, Narrow),
    InsertLow(T, T, Narrow),
    SignedField {
        base: T,
        offset: u32,
        width: Narrow,
    },
    Move64(T),
    Constant64(u64),
    Add64(T, T),
    Sub64(T, T),
    AddImm64(T, u64),
    SubImm64(T, u64),
    Test64(T, T),
    Equal64(T, T),
    SignedLt64(T, T),
    SignedLe64(T, T),
    UnsignedLt64(T, T),
    UnsignedLe64(T, T),
    Select64(T, T, T),
    Field64 {
        base: T,
        offset: u32,
    },
    WriteField64 {
        base: T,
        offset: u32,
        source: T,
    },
    CopyWide(T),
    TableWord {
        base: T,
        index: T,
        span: Span,
        words: [u32; 16],
        add: Option<T>,
    },
    RotateImmediate(T, u8),
    NarrowField {
        base: T,
        offset: u32,
        width: Narrow,
    },
    Frame {
        action: super::FrameOp,
        before: i64,
        after: i64,
        closed: bool,
    },
    EntryMarker,
    Padding,
    Copy32(T),
    Constant32(u32),
    Add32(T, T),
    AddImmediate(T, u32),
    StackInput {
        offset: i32,
        width: super::Width,
    },
    Test32(T, T),
    IsZero(T),
    SubImmediate(T, u32),
    Multiply(T, u32),
    AndImmediate(T, u32),
    ShiftLeft(T, u8),
    ShiftRight(T, u8),
    ShiftArith32(T, u8),
    ShiftLeft64(T, u8),
    ShiftRight64(T, u8),
    ShiftArith64(T, u8),
    And64(T, T),
    Or64(T, T),
    Xor64(T, T),
    AndImm64(T, u64),
    OrImm64(T, u64),
    XorImm64(T, u64),
    Not64(T),
    Neg64(T),
    SignExtend32To64(T),
    ScaledAdd64(T, T, u32, u64),
    TestImm32(T, u32),
    EqualImm64(T, u64),
    SignedLtImm64(T, u64),
    SignedLeImm64(T, u64),
    UnsignedLtImm64(T, u64),
    UnsignedLeImm64(T, u64),
    SignedLtImmediate(T, u32),
    SignedLeImmediate(T, u32),
    UnsignedLeImmediate(T, u32),
    FieldEqualImm32 {
        base: T,
        offset: u32,
        imm: u32,
    },
    FieldEqualImm64 {
        base: T,
        offset: u32,
        imm: u64,
    },
    /// Verified interprocedural direct call lowered through R4.17 `CallSummary`.
    /// `clobbered_mask` records non-preserved slots invalidated immediately after the call.
    CallResult {
        target: u64,
        args: [Option<T>; 4],
        arg_count: u8,
        wide_args: u8,
        wide_return: bool,
        clobbered_mask: u16,
    },
    /// Explicit call with provenance separation (machine-verified summary vs
    /// R4.18.2 external PLT/GOT/IAT import vs unverified internal ABI contract).
    AbiCall {
        target: u64,
        args: [Option<T>; 6],
        arg_count: u8,
        wide_args: u8,
        wide_return: bool,
        clobbered_mask: u16,
        provenance: CallProvenance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_name: Option<CallSymbol>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        tail: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        noreturn: bool,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        fp_args: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fp_return: Option<FpType>,
        #[serde(default, skip_serializing_if = "is_zero_u16")]
        xmm_clobbered_mask: u16,
    },
    /// Trace-level architectural hardware trap (`ud2` or Win64 `int 0x29`).
    Trap,
    /// Trace-level direct indirect-call through a R4.18.2-verified import slot (PE IAT / ELF GOT).
    ImportCallSlot {
        slot_va: u64,
        import_name: CallSymbol,
    },
    /// Trace-level indirect tail-jump through a R4.18.2-verified import slot (ELF GOT / PE IAT).
    ImportTailSlot {
        slot_va: u64,
        import_name: CallSymbol,
    },
    SignedField32To64 {
        base: T,
        offset: i32,
    },
    FieldLoadSignedOff {
        base: T,
        offset: i32,
        bits: u8,
        signed: bool,
    },
    FieldLoadExt64 {
        base: T,
        offset: i32,
        bits: u8,
        signed: bool,
    },
    FieldWriteNarrow {
        base: T,
        offset: i32,
        width: Narrow,
        source: T,
    },
    FieldWriteImm {
        base: T,
        offset: i32,
        bits: u8,
        imm: u64,
    },
    FieldRmw {
        base: T,
        offset: i32,
        bits: u8,
        op: MemRmwOp,
        rhs: Option<T>,
        imm: u64,
    },
    FieldEqualImmNarrow {
        base: T,
        offset: i32,
        width: Narrow,
        imm: u16,
    },
    FieldUnsignedLtImm32 {
        base: T,
        offset: i32,
        imm: u32,
    },
    FieldEqualReg {
        base: T,
        offset: i32,
        bits: u8,
        reg: T,
        mem_lhs: bool,
        #[serde(default)]
        cmp: CmpPred,
    },
    FieldBinOpReg {
        base: T,
        offset: i32,
        bits: u8,
        op: MemRmwOp,
        dst: T,
    },
    IndexedLoad {
        base: T,
        index: T,
        scale: u8,
        disp: i32,
        bits: u8,
        signed: bool,
    },
    IndexedStore {
        base: T,
        index: T,
        scale: u8,
        disp: i32,
        bits: u8,
        source: Option<T>,
        imm: u64,
    },
    IndexedEqualImm {
        base: T,
        index: T,
        scale: u8,
        disp: i32,
        bits: u8,
        imm: u64,
    },
    IndexedEqualReg {
        base: T,
        index: T,
        scale: u8,
        disp: i32,
        bits: u8,
        reg: T,
        mem_lhs: bool,
        #[serde(default)]
        cmp: CmpPred,
    },
    StaticTableWord {
        index: T,
        table_va: u64,
        scale: u8,
        xor_dst: Option<T>,
    },
    ReadRip64 {
        va: u64,
    },
    Store64 {
        offset: i32,
        source: T,
    },
    StackRmw64 {
        offset: i32,
        op: MemRmwOp,
        rhs: Option<T>,
        imm: u64,
    },
    StackBinOp64 {
        dst: T,
        offset: i32,
        base: i32,
        source: T,
        op: MemRmwOp,
    },
    PushArg {
        source: Option<T>,
        imm: Option<u64>,
    },
    SetByte {
        dst: T,
        cond: T,
        invert: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pred: Option<CmpPred>,
    },
    /// Program-level `setcc r8` consuming a different predicate from an already-consumed 64-bit `cmp`.
    SetByteCmp64 {
        dst: T,
        cmp: T,
        lhs: T,
        rhs: T,
        pred: CmpPred,
        invert: bool,
    },
    /// Trace-level `cmovcc r64` consuming a different predicate from an already-consumed `cmp`.
    SelectPred64 {
        cond: T,
        pred: CmpPred,
        invert: bool,
        yes: T,
        no: T,
    },
    /// Program-level `cmovcc r64` consuming a different predicate from an already-consumed 64-bit `cmp`.
    SelectCmp64 {
        cmp: T,
        lhs: T,
        rhs: T,
        pred: CmpPred,
        invert: bool,
        yes: T,
        no: T,
    },
    /// Trace-level conditional branch consuming a distinct predicate from an already-consumed `cmp`.
    CmpBranch {
        zero: T,
        pred: CmpPred,
        on_true: bool,
        taken: u64,
        other: u64,
    },
    /// 64-bit `cmove`/`cmovne` consuming the ZF flag produced by an immediately preceding `sbb r, r`.
    SelectNonZero64(T, T, T),
    BorrowMask64(T),
    ShiftRightVar64(T, T),
    ShiftLeftVar64(T, T),
    Mul64(T, T),
    MulImm64(T, u64),
    MulOverflow64(T, T),
    OverflowBranch {
        word: T,
        on_overflow: bool,
        taken: u64,
        other: u64,
    },
    Div64(T, T, T),
    SignLtZero32(T),
    SignLtZero64(T),
    SubSignLtZero32(T, T),
    SubSignLtZero64(T, T),
    ResultBranch64 {
        word: T,
        on_equal: bool,
        taken: u64,
        other: u64,
    },
    SignBranch64 {
        word: T,
        on_negative: bool,
        taken: u64,
        other: u64,
    },
    CompareNarrow(T, T, Narrow),
    UnsignedLtNarrow(T, T, Narrow),
    CompareNarrowImm(T, u16, Narrow),
    TestByte(T, T),
    NotZero32(T),
    NotZero64(T),
    // Branch consumes the carry flag of the immediately preceding SUB.
    BorrowBranch {
        word: T,
        on_borrow: bool,
        taken: u64,
        other: u64,
    },
    // Raw LEA consumes the implicit remainder of a guarded DIV.
    ScaleRemainder(T, u32),
    // Joined SSA retains the producer and its pre-write operands.
    Borrow32(T, T, T),
    ScaledRemainder32(T, T, T, u32),
    ResultBranch {
        word: T,
        on_equal: bool,
        taken: u64,
        other: u64,
    },
    WriteField32 {
        base: T,
        offset: u32,
        source: T,
    },
    Store32 {
        offset: i32,
        source: T,
    },
    Reload {
        offset: i32,
        base: i32,
        source: T,
        width: super::Width,
    },
    Sub32(T, T),
    Xor32(T, T),
    Address64(u64),
    ReadLe32 {
        span: Span,
        bytes: [u8; 4],
    },
    MaskedZero(T, u8),
    ScaledAdd(T, T, u32, u32),
    Equal32(T, T),
    EqualImmediate(T, u32),
    Or32(T, T),
    And32(T, T),
    Multiply32(T, T),
    RotateLeft32(T, T),
    RotateRight32(T, T),
    Product64(T, T),
    Upper32(T),
    UnsignedLt32(T, T),
    UnsignedLe32(T, T),
    SignedLt32(T, T),
    SignedLe32(T, T),
    UnsignedLtImmediate(T, u32),
    SelectBelow32(T, T, T, T),
    Select32(T, T, T),
    ByteLogic32(T, u32, u32),
    TableByte {
        base: T,
        index: T,
        span: Span,
        bytes: [u8; 4],
    },
    Quotient32(T, T, T),
    XorImmediate(T, u32),
    OrImmediate(T, u32),
    Neg32(T),
    Not32(T),
    Field32 {
        base: T,
        offset: u32,
    },
    DirectCall(u64),
    Branch {
        zero: T,
        on_equal: bool,
        taken: u64,
        other: u64,
    },
    Jump(u64),
    Return,
    Opaque(Stop),
    // R4.18.6 integer, narrow `test`, extension, bounded table, var-shift, and `bt` ops.
    TestNarrow(T, T, Narrow),
    TestNarrowSign(T, T, Narrow),
    TestNarrowImm(T, u16, Narrow),
    TestNarrowImmSign(T, u16, Narrow),
    TestImm32Sign(T, u32),
    TestImm64(T, u64),
    TestImm64Sign(T, u64),
    TestFieldImm {
        base: T,
        offset: i32,
        bits: u8,
        imm: u64,
        sign: bool,
    },
    TestFieldReg {
        base: T,
        offset: i32,
        bits: u8,
        reg: T,
        sign: bool,
    },
    ZeroExtend64(T, Narrow),
    SignExtend64(T, Narrow),
    TableByte16 {
        base: T,
        index: T,
        span: Span,
        bytes: [u8; 16],
    },
    TableWord4 {
        base: T,
        index: T,
        span: Span,
        words: [u32; 4],
        add: Option<T>,
    },
    ShiftLeftVar32(T, T),
    ShiftRightVar32(T, T),
    ShiftArithVar32(T, T),
    ShiftArithVar64(T, T),
    RotateLeftVar64(T, T),
    RotateRightVar64(T, T),
    BitTestImm32(T, u8),
    BitTestImm64(T, u8),
    BitTestReg32(T, T),
    BitTestReg64(T, T),
    CarryBranch {
        flag: T,
        on_carry: bool,
        taken: u64,
        other: u64,
    },
    // R4.18.6 scalar SSE / IEEE-754 floating-point ops.
    FloatCopy32(T),
    FloatCopy64(T),
    FloatZero32,
    FloatZero64,
    FloatConst32 {
        span: Span,
        bits: u32,
    },
    FloatConst64 {
        span: Span,
        bits: u64,
    },
    FloatBin32(FloatBinOp, T, T),
    FloatBin64(FloatBinOp, T, T),
    FloatBinConst32 {
        op: FloatBinOp,
        lhs: T,
        span: Span,
        bits: u32,
    },
    FloatBinConst64 {
        op: FloatBinOp,
        lhs: T,
        span: Span,
        bits: u64,
    },
    FloatFieldLoad {
        base: T,
        offset: i32,
        double: bool,
    },
    FloatFieldStore {
        base: T,
        offset: i32,
        source: T,
        double: bool,
    },
    FloatStoreStack {
        offset: i32,
        source: T,
        double: bool,
    },
    FloatReloadStack {
        offset: i32,
        base: i32,
        source: T,
        double: bool,
    },
    FloatFromInt {
        src: T,
        src_wide: bool,
        dst_double: bool,
    },
    FloatTruncToInt {
        src: T,
        src_double: bool,
        dst_wide: bool,
    },
    FloatConvert {
        src: T,
        dst_double: bool,
    },
    FloatCmp32 {
        pred: FloatPred,
        lhs: T,
        rhs: T,
    },
    FloatCmp64 {
        pred: FloatPred,
        lhs: T,
        rhs: T,
    },
    FloatCmpBranch {
        cmp: T,
        pred: FloatPred,
        on_true: bool,
        taken: u64,
        other: u64,
    },
}

impl<T: Copy> Op<T> {
    /// Effects requiring a global proof do not count in partial reports.
    pub fn modeled(self, partial: bool) -> bool {
        !matches!(self, Self::Opaque(_))
            && !(partial
                && matches!(
                    self,
                    Self::StackInput { .. }
                        | Self::DirectCall(_)
                        | Self::Field64 { .. }
                        | Self::WriteField64 { .. }
                        | Self::Field32 { .. }
                        | Self::WriteField32 { .. }
                        | Self::NarrowField { .. }
                        | Self::SignedField { .. }
                        | Self::FieldEqualImm32 { .. }
                        | Self::FieldEqualImm64 { .. }
                        | Self::FieldEqualImmNarrow { .. }
                        | Self::FieldUnsignedLtImm32 { .. }
                        | Self::FieldEqualReg { .. }
                        | Self::FieldBinOpReg { .. }
                        | Self::SignedField32To64 { .. }
                        | Self::FieldLoadSignedOff { .. }
                        | Self::FieldLoadExt64 { .. }
                        | Self::FieldWriteNarrow { .. }
                        | Self::FieldWriteImm { .. }
                        | Self::FieldRmw { .. }
                        | Self::IndexedLoad { .. }
                        | Self::IndexedStore { .. }
                        | Self::IndexedEqualImm { .. }
                        | Self::IndexedEqualReg { .. }
                        | Self::StaticTableWord { .. }
                        | Self::ReadRip64 { .. }
                        | Self::ImportCallSlot { .. }
                        | Self::ImportTailSlot { .. }
                        | Self::PushArg { .. }
                        | Self::CallResult { .. }
                        | Self::AbiCall { .. }
                        | Self::TestFieldImm { .. }
                        | Self::TestFieldReg { .. }
                        | Self::FloatFieldLoad { .. }
                        | Self::FloatFieldStore { .. }
                        | Self::Quotient32(..)
                        | Self::Div64(..)
                        | Self::ScaleRemainder(..)
                ))
    }

    pub fn is_bit_test(self) -> bool {
        matches!(
            self,
            Self::BitTestImm32(..)
                | Self::BitTestImm64(..)
                | Self::BitTestReg32(..)
                | Self::BitTestReg64(..)
        )
    }

    pub fn is_float_cmp(self) -> bool {
        matches!(self, Self::FloatCmp32 { .. } | Self::FloatCmp64 { .. })
    }

    pub fn wide_effect(self) -> bool {
        matches!(
            self,
            Self::Move64(..)
                | Self::Constant64(..)
                | Self::Add64(..)
                | Self::Sub64(..)
                | Self::AddImm64(..)
                | Self::SubImm64(..)
                | Self::ShiftLeft64(..)
                | Self::ShiftRight64(..)
                | Self::ShiftArith64(..)
                | Self::And64(..)
                | Self::Or64(..)
                | Self::Xor64(..)
                | Self::AndImm64(..)
                | Self::OrImm64(..)
                | Self::XorImm64(..)
                | Self::Not64(..)
                | Self::Neg64(..)
                | Self::ScaledAdd64(..)
                | Self::Select64(..)
                | Self::Field64 { .. }
                | Self::WriteField64 { .. }
                | Self::SignedField32To64 { .. }
                | Self::FieldLoadSignedOff { bits: 64, .. }
                | Self::FieldLoadExt64 { .. }
                | Self::FieldBinOpReg { bits: 64, .. }
                | Self::IndexedLoad { bits: 64, .. }
                | Self::ReadRip64 { .. }
                | Self::Store64 { .. }
                | Self::StackRmw64 { .. }
                | Self::StackBinOp64 { .. }
                | Self::SetByte { .. }
                | Self::SetByteCmp64 { .. }
                | Self::SelectPred64 { .. }
                | Self::SelectCmp64 { .. }
                | Self::SelectNonZero64(..)
                | Self::BorrowMask64(..)
                | Self::ShiftRightVar64(..)
                | Self::ShiftLeftVar64(..)
                | Self::Mul64(..)
                | Self::MulImm64(..)
                | Self::Div64(..)
                | Self::ZeroExtend64(..)
                | Self::SignExtend64(..)
                | Self::ShiftArithVar64(..)
                | Self::RotateLeftVar64(..)
                | Self::RotateRightVar64(..)
                | Self::FloatFromInt { src_wide: true, .. }
                | Self::FloatTruncToInt { dst_wide: true, .. }
        )
    }
    pub fn wide_predicate(self) -> bool {
        matches!(
            self,
            Self::Test64(..)
                | Self::Equal64(..)
                | Self::SignedLt64(..)
                | Self::SignedLe64(..)
                | Self::UnsignedLt64(..)
                | Self::UnsignedLe64(..)
                | Self::EqualImm64(..)
                | Self::SignedLtImm64(..)
                | Self::SignedLeImm64(..)
                | Self::UnsignedLtImm64(..)
                | Self::UnsignedLeImm64(..)
                | Self::SignLtZero64(..)
                | Self::SubSignLtZero64(..)
                | Self::NotZero64(..)
                | Self::MulOverflow64(..)
                | Self::FieldEqualReg { bits: 64, .. }
                | Self::IndexedEqualReg { bits: 64, .. }
                | Self::TestImm64(..)
                | Self::TestImm64Sign(..)
                | Self::TestFieldImm { bits: 64, .. }
                | Self::TestFieldReg { bits: 64, .. }
                | Self::BitTestImm64(..)
                | Self::BitTestReg64(..)
        )
    }
    pub fn is_memory_write(self) -> bool {
        matches!(
            self,
            Self::WriteField32 { .. }
                | Self::WriteField64 { .. }
                | Self::FieldWriteNarrow { .. }
                | Self::FieldWriteImm { .. }
                | Self::FieldRmw { .. }
                | Self::IndexedStore { .. }
                | Self::FloatFieldStore { .. }
                | Self::PushArg { .. }
        )
    }
    pub fn is_predicate(self) -> bool {
        matches!(
            self,
            Self::Test64(..)
                | Self::Equal64(..)
                | Self::SignedLt64(..)
                | Self::SignedLe64(..)
                | Self::UnsignedLt64(..)
                | Self::UnsignedLe64(..)
                | Self::EqualImm64(..)
                | Self::SignedLtImm64(..)
                | Self::SignedLeImm64(..)
                | Self::UnsignedLtImm64(..)
                | Self::UnsignedLeImm64(..)
                | Self::FieldEqualImm32 { .. }
                | Self::FieldEqualImm64 { .. }
                | Self::FieldEqualImmNarrow { .. }
                | Self::FieldUnsignedLtImm32 { .. }
                | Self::FieldEqualReg { .. }
                | Self::IndexedEqualImm { .. }
                | Self::IndexedEqualReg { .. }
                | Self::TestImm32(..)
                | Self::Equal32(..)
                | Self::UnsignedLe32(..)
                | Self::SignedLt32(..)
                | Self::SignedLe32(..)
                | Self::UnsignedLtImmediate(..)
                | Self::UnsignedLeImmediate(..)
                | Self::SignedLtImmediate(..)
                | Self::SignedLeImmediate(..)
                | Self::UnsignedLt32(..)
                | Self::EqualImmediate(..)
                | Self::MaskedZero(..)
                | Self::Test32(..)
                | Self::SignLtZero32(..)
                | Self::SignLtZero64(..)
                | Self::SubSignLtZero32(..)
                | Self::SubSignLtZero64(..)
                | Self::CompareNarrow(..)
                | Self::UnsignedLtNarrow(..)
                | Self::CompareNarrowImm(..)
                | Self::TestByte(..)
                | Self::NotZero32(..)
                | Self::NotZero64(..)
                | Self::MulOverflow64(..)
                | Self::TestNarrow(..)
                | Self::TestNarrowSign(..)
                | Self::TestNarrowImm(..)
                | Self::TestNarrowImmSign(..)
                | Self::TestImm32Sign(..)
                | Self::TestImm64(..)
                | Self::TestImm64Sign(..)
                | Self::TestFieldImm { .. }
                | Self::TestFieldReg { .. }
                | Self::BitTestImm32(..)
                | Self::BitTestImm64(..)
                | Self::BitTestReg32(..)
                | Self::BitTestReg64(..)
                | Self::FloatCmp32 { .. }
                | Self::FloatCmp64 { .. }
        )
    }
    pub fn field(self) -> Option<(T, u32, u32)> {
        match self {
            Self::Field64 { base, offset }
            | Self::WriteField64 { base, offset, .. }
            | Self::FieldEqualImm64 { base, offset, .. } => Some((base, offset, 64)),
            Self::Field32 { base, offset }
            | Self::WriteField32 { base, offset, .. }
            | Self::FieldEqualImm32 { base, offset, .. } => Some((base, offset, 32)),
            Self::SignedField {
                base,
                offset,
                width,
            }
            | Self::NarrowField {
                base,
                offset,
                width,
            } => Some((base, offset, width.bits())),
            _ => None,
        }
    }

    pub fn map<U>(self, mut read: impl FnMut(T) -> U) -> Op<U> {
        match self {
            Self::SignExtend(x, w) => Op::SignExtend(read(x), w),
            Self::InsertLow(x, y, w) => Op::InsertLow(read(x), read(y), w),
            Self::SignedField {
                base,
                offset,
                width,
            } => Op::SignedField {
                base: read(base),
                offset,
                width,
            },
            Self::Move64(x) => Op::Move64(read(x)),
            Self::Constant64(n) => Op::Constant64(n),
            Self::Add64(x, y) => Op::Add64(read(x), read(y)),
            Self::Sub64(x, y) => Op::Sub64(read(x), read(y)),
            Self::AddImm64(x, n) => Op::AddImm64(read(x), n),
            Self::SubImm64(x, n) => Op::SubImm64(read(x), n),
            Self::Test64(x, y) => Op::Test64(read(x), read(y)),
            Self::Equal64(x, y) => Op::Equal64(read(x), read(y)),
            Self::SignedLt64(x, y) => Op::SignedLt64(read(x), read(y)),
            Self::SignedLe64(x, y) => Op::SignedLe64(read(x), read(y)),
            Self::UnsignedLt64(x, y) => Op::UnsignedLt64(read(x), read(y)),
            Self::UnsignedLe64(x, y) => Op::UnsignedLe64(read(x), read(y)),
            Self::Select64(c, x, y) => Op::Select64(read(c), read(x), read(y)),
            Self::Field64 { base, offset } => Op::Field64 {
                base: read(base),
                offset,
            },
            Self::WriteField64 {
                base,
                offset,
                source,
            } => Op::WriteField64 {
                base: read(base),
                offset,
                source: read(source),
            },
            Self::CopyWide(x) => Op::CopyWide(read(x)),
            Self::TableWord {
                base,
                index,
                span,
                words,
                add,
            } => Op::TableWord {
                base: read(base),
                index: read(index),
                span,
                words,
                add: add.map(read),
            },
            Self::ZeroExtend(x, w) => Op::ZeroExtend(read(x), w),
            Self::RotateImmediate(x, n) => Op::RotateImmediate(read(x), n),
            Self::NarrowField {
                base,
                offset,
                width,
            } => Op::NarrowField {
                base: read(base),
                offset,
                width,
            },
            Self::Frame {
                action,
                before,
                after,
                closed,
            } => Op::Frame {
                action,
                before,
                after,
                closed,
            },
            Self::EntryMarker => Op::EntryMarker,
            Self::Padding => Op::Padding,
            Self::Copy32(a) => Op::Copy32(read(a)),
            Self::Constant32(n) => Op::Constant32(n),
            Self::Add32(a, b) => Op::Add32(read(a), read(b)),
            Self::AddImmediate(a, b) => Op::AddImmediate(read(a), b),
            Self::StackInput { offset, width } => Op::StackInput { offset, width },
            Self::BorrowBranch {
                word,
                on_borrow,
                taken,
                other,
            } => Op::BorrowBranch {
                word: read(word),
                on_borrow,
                taken,
                other,
            },
            Self::ScaleRemainder(q, k) => Op::ScaleRemainder(read(q), k),
            Self::Borrow32(d, x, y) => Op::Borrow32(read(d), read(x), read(y)),
            Self::ScaledRemainder32(q, x, y, k) => {
                Op::ScaledRemainder32(read(q), read(x), read(y), k)
            }
            Self::ResultBranch {
                word,
                on_equal,
                taken,
                other,
            } => Op::ResultBranch {
                word: read(word),
                on_equal,
                taken,
                other,
            },
            Self::Test32(a, b) => Op::Test32(read(a), read(b)),
            Self::IsZero(a) => Op::IsZero(read(a)),
            Self::SubImmediate(a, b) => Op::SubImmediate(read(a), b),
            Self::Multiply(a, b) => Op::Multiply(read(a), b),
            Self::AndImmediate(a, b) => Op::AndImmediate(read(a), b),
            Self::ShiftLeft(a, b) => Op::ShiftLeft(read(a), b),
            Self::ShiftRight(a, b) => Op::ShiftRight(read(a), b),
            Self::ShiftArith32(a, b) => Op::ShiftArith32(read(a), b),
            Self::ShiftLeft64(a, b) => Op::ShiftLeft64(read(a), b),
            Self::ShiftRight64(a, b) => Op::ShiftRight64(read(a), b),
            Self::ShiftArith64(a, b) => Op::ShiftArith64(read(a), b),
            Self::And64(x, y) => Op::And64(read(x), read(y)),
            Self::Or64(x, y) => Op::Or64(read(x), read(y)),
            Self::Xor64(x, y) => Op::Xor64(read(x), read(y)),
            Self::AndImm64(x, k) => Op::AndImm64(read(x), k),
            Self::OrImm64(x, k) => Op::OrImm64(read(x), k),
            Self::XorImm64(x, k) => Op::XorImm64(read(x), k),
            Self::Not64(x) => Op::Not64(read(x)),
            Self::Neg64(x) => Op::Neg64(read(x)),
            Self::SignExtend32To64(x) => Op::SignExtend32To64(read(x)),
            Self::ScaledAdd64(a, b, scale, offset) => {
                Op::ScaledAdd64(read(a), read(b), scale, offset)
            }
            Self::TestImm32(x, k) => Op::TestImm32(read(x), k),
            Self::EqualImm64(x, k) => Op::EqualImm64(read(x), k),
            Self::SignedLtImm64(x, k) => Op::SignedLtImm64(read(x), k),
            Self::SignedLeImm64(x, k) => Op::SignedLeImm64(read(x), k),
            Self::UnsignedLtImm64(x, k) => Op::UnsignedLtImm64(read(x), k),
            Self::UnsignedLeImm64(x, k) => Op::UnsignedLeImm64(read(x), k),
            Self::SignedLtImmediate(x, k) => Op::SignedLtImmediate(read(x), k),
            Self::SignedLeImmediate(x, k) => Op::SignedLeImmediate(read(x), k),
            Self::UnsignedLeImmediate(x, k) => Op::UnsignedLeImmediate(read(x), k),
            Self::FieldEqualImm32 { base, offset, imm } => Op::FieldEqualImm32 {
                base: read(base),
                offset,
                imm,
            },
            Self::FieldEqualImm64 { base, offset, imm } => Op::FieldEqualImm64 {
                base: read(base),
                offset,
                imm,
            },
            Self::CallResult {
                target,
                args,
                arg_count,
                wide_args,
                wide_return,
                clobbered_mask,
            } => {
                let mut mapped = [None, None, None, None];
                for i in 0..usize::from(arg_count).min(4) {
                    mapped[i] = args[i].map(&mut read);
                }
                Op::CallResult {
                    target,
                    args: mapped,
                    arg_count,
                    wide_args,
                    wide_return,
                    clobbered_mask,
                }
            }
            Self::AbiCall {
                target,
                args,
                arg_count,
                wide_args,
                wide_return,
                clobbered_mask,
                provenance,
                import_name,
                tail,
                noreturn,
                fp_args,
                fp_return,
                xmm_clobbered_mask,
            } => {
                let mut mapped = [None, None, None, None, None, None];
                for i in 0..usize::from(arg_count).min(6) {
                    mapped[i] = args[i].map(&mut read);
                }
                Op::AbiCall {
                    target,
                    args: mapped,
                    arg_count,
                    wide_args,
                    wide_return,
                    clobbered_mask,
                    provenance,
                    import_name,
                    tail,
                    noreturn,
                    fp_args,
                    fp_return,
                    xmm_clobbered_mask,
                }
            }
            Self::Trap => Op::Trap,
            Self::ImportCallSlot {
                slot_va,
                import_name,
            } => Op::ImportCallSlot {
                slot_va,
                import_name,
            },
            Self::ImportTailSlot {
                slot_va,
                import_name,
            } => Op::ImportTailSlot {
                slot_va,
                import_name,
            },
            Self::SignedField32To64 { base, offset } => Op::SignedField32To64 {
                base: read(base),
                offset,
            },
            Self::FieldLoadSignedOff {
                base,
                offset,
                bits,
                signed,
            } => Op::FieldLoadSignedOff {
                base: read(base),
                offset,
                bits,
                signed,
            },
            Self::FieldLoadExt64 {
                base,
                offset,
                bits,
                signed,
            } => Op::FieldLoadExt64 {
                base: read(base),
                offset,
                bits,
                signed,
            },
            Self::FieldWriteNarrow {
                base,
                offset,
                width,
                source,
            } => Op::FieldWriteNarrow {
                base: read(base),
                offset,
                width,
                source: read(source),
            },
            Self::FieldWriteImm {
                base,
                offset,
                bits,
                imm,
            } => Op::FieldWriteImm {
                base: read(base),
                offset,
                bits,
                imm,
            },
            Self::FieldRmw {
                base,
                offset,
                bits,
                op,
                rhs,
                imm,
            } => Op::FieldRmw {
                base: read(base),
                offset,
                bits,
                op,
                rhs: rhs.map(read),
                imm,
            },
            Self::FieldEqualImmNarrow {
                base,
                offset,
                width,
                imm,
            } => Op::FieldEqualImmNarrow {
                base: read(base),
                offset,
                width,
                imm,
            },
            Self::FieldUnsignedLtImm32 { base, offset, imm } => Op::FieldUnsignedLtImm32 {
                base: read(base),
                offset,
                imm,
            },
            Self::FieldEqualReg {
                base,
                offset,
                bits,
                reg,
                mem_lhs,
                cmp,
            } => Op::FieldEqualReg {
                base: read(base),
                offset,
                bits,
                reg: read(reg),
                mem_lhs,
                cmp,
            },
            Self::FieldBinOpReg {
                base,
                offset,
                bits,
                op,
                dst,
            } => Op::FieldBinOpReg {
                base: read(base),
                offset,
                bits,
                op,
                dst: read(dst),
            },
            Self::IndexedLoad {
                base,
                index,
                scale,
                disp,
                bits,
                signed,
            } => Op::IndexedLoad {
                base: read(base),
                index: read(index),
                scale,
                disp,
                bits,
                signed,
            },
            Self::IndexedStore {
                base,
                index,
                scale,
                disp,
                bits,
                source,
                imm,
            } => Op::IndexedStore {
                base: read(base),
                index: read(index),
                scale,
                disp,
                bits,
                source: source.map(read),
                imm,
            },
            Self::IndexedEqualImm {
                base,
                index,
                scale,
                disp,
                bits,
                imm,
            } => Op::IndexedEqualImm {
                base: read(base),
                index: read(index),
                scale,
                disp,
                bits,
                imm,
            },
            Self::IndexedEqualReg {
                base,
                index,
                scale,
                disp,
                bits,
                reg,
                mem_lhs,
                cmp,
            } => Op::IndexedEqualReg {
                base: read(base),
                index: read(index),
                scale,
                disp,
                bits,
                reg: read(reg),
                mem_lhs,
                cmp,
            },
            Self::StaticTableWord {
                index,
                table_va,
                scale,
                xor_dst,
            } => Op::StaticTableWord {
                index: read(index),
                table_va,
                scale,
                xor_dst: xor_dst.map(read),
            },
            Self::ReadRip64 { va } => Op::ReadRip64 { va },
            Self::Store64 { offset, source } => Op::Store64 {
                offset,
                source: read(source),
            },
            Self::StackRmw64 {
                offset,
                op,
                rhs,
                imm,
            } => Op::StackRmw64 {
                offset,
                op,
                rhs: rhs.map(read),
                imm,
            },
            Self::StackBinOp64 {
                dst,
                offset,
                base,
                source,
                op,
            } => Op::StackBinOp64 {
                dst: read(dst),
                offset,
                base,
                source: read(source),
                op,
            },
            Self::PushArg { source, imm } => Op::PushArg {
                source: source.map(read),
                imm,
            },
            Self::SetByte {
                dst,
                cond,
                invert,
                pred,
            } => Op::SetByte {
                dst: read(dst),
                cond: read(cond),
                invert,
                pred,
            },
            Self::SetByteCmp64 {
                dst,
                cmp,
                lhs,
                rhs,
                pred,
                invert,
            } => Op::SetByteCmp64 {
                dst: read(dst),
                cmp: read(cmp),
                lhs: read(lhs),
                rhs: read(rhs),
                pred,
                invert,
            },
            Self::SelectPred64 {
                cond,
                pred,
                invert,
                yes,
                no,
            } => Op::SelectPred64 {
                cond: read(cond),
                pred,
                invert,
                yes: read(yes),
                no: read(no),
            },
            Self::SelectCmp64 {
                cmp,
                lhs,
                rhs,
                pred,
                invert,
                yes,
                no,
            } => Op::SelectCmp64 {
                cmp: read(cmp),
                lhs: read(lhs),
                rhs: read(rhs),
                pred,
                invert,
                yes: read(yes),
                no: read(no),
            },
            Self::CmpBranch {
                zero,
                pred,
                on_true,
                taken,
                other,
            } => Op::CmpBranch {
                zero: read(zero),
                pred,
                on_true,
                taken,
                other,
            },
            Self::SelectNonZero64(t, y, n) => Op::SelectNonZero64(read(t), read(y), read(n)),
            Self::BorrowMask64(c) => Op::BorrowMask64(read(c)),
            Self::ShiftRightVar64(x, c) => Op::ShiftRightVar64(read(x), read(c)),
            Self::ShiftLeftVar64(x, c) => Op::ShiftLeftVar64(read(x), read(c)),
            Self::Mul64(a, b) => Op::Mul64(read(a), read(b)),
            Self::MulImm64(a, k) => Op::MulImm64(read(a), k),
            Self::MulOverflow64(a, b) => Op::MulOverflow64(read(a), read(b)),
            Self::OverflowBranch {
                word,
                on_overflow,
                taken,
                other,
            } => Op::OverflowBranch {
                word: read(word),
                on_overflow,
                taken,
                other,
            },
            Self::Div64(lo, hi, d) => Op::Div64(read(lo), read(hi), read(d)),
            Self::SignLtZero32(x) => Op::SignLtZero32(read(x)),
            Self::SignLtZero64(x) => Op::SignLtZero64(read(x)),
            Self::SubSignLtZero32(x, y) => Op::SubSignLtZero32(read(x), read(y)),
            Self::SubSignLtZero64(x, y) => Op::SubSignLtZero64(read(x), read(y)),
            Self::ResultBranch64 {
                word,
                on_equal,
                taken,
                other,
            } => Op::ResultBranch64 {
                word: read(word),
                on_equal,
                taken,
                other,
            },
            Self::SignBranch64 {
                word,
                on_negative,
                taken,
                other,
            } => Op::SignBranch64 {
                word: read(word),
                on_negative,
                taken,
                other,
            },
            Self::CompareNarrow(a, b, w) => Op::CompareNarrow(read(a), read(b), w),
            Self::UnsignedLtNarrow(a, b, w) => Op::UnsignedLtNarrow(read(a), read(b), w),
            Self::CompareNarrowImm(a, k, w) => Op::CompareNarrowImm(read(a), k, w),
            Self::TestByte(a, b) => Op::TestByte(read(a), read(b)),
            Self::NotZero32(x) => Op::NotZero32(read(x)),
            Self::NotZero64(x) => Op::NotZero64(read(x)),
            Self::WriteField32 {
                base,
                offset,
                source,
            } => Op::WriteField32 {
                base: read(base),
                offset,
                source: read(source),
            },
            Self::Store32 { offset, source } => Op::Store32 {
                offset,
                source: read(source),
            },
            Self::Reload {
                offset,
                base,
                source,
                width,
            } => Op::Reload {
                offset,
                base,
                source: read(source),
                width,
            },
            Self::Sub32(a, b) => Op::Sub32(read(a), read(b)),
            Self::Xor32(a, b) => Op::Xor32(read(a), read(b)),
            Self::Address64(va) => Op::Address64(va),
            Self::ReadLe32 { span, bytes } => Op::ReadLe32 { span, bytes },
            Self::MaskedZero(a, mask) => Op::MaskedZero(read(a), mask),
            Self::ScaledAdd(a, b, scale, offset) => Op::ScaledAdd(read(a), read(b), scale, offset),
            Self::EqualImmediate(x, k) => Op::EqualImmediate(read(x), k),
            Self::Or32(x, y) => Op::Or32(read(x), read(y)),
            Self::And32(x, y) => Op::And32(read(x), read(y)),
            Self::RotateLeft32(x, y) => Op::RotateLeft32(read(x), read(y)),
            Self::RotateRight32(x, y) => Op::RotateRight32(read(x), read(y)),
            Self::Product64(x, y) => Op::Product64(read(x), read(y)),
            Self::Upper32(x) => Op::Upper32(read(x)),
            Self::UnsignedLt32(x, y) => Op::UnsignedLt32(read(x), read(y)),
            Self::UnsignedLe32(x, y) => Op::UnsignedLe32(read(x), read(y)),
            Self::SignedLt32(x, y) => Op::SignedLt32(read(x), read(y)),
            Self::SignedLe32(x, y) => Op::SignedLe32(read(x), read(y)),
            Self::UnsignedLtImmediate(x, y) => Op::UnsignedLtImmediate(read(x), y),
            Self::SelectBelow32(a, b, x, y) => {
                Op::SelectBelow32(read(a), read(b), read(x), read(y))
            }
            Self::Select32(c, x, y) => Op::Select32(read(c), read(x), read(y)),
            Self::Quotient32(lo, hi, d) => Op::Quotient32(read(lo), read(hi), read(d)),
            Self::TableByte {
                base,
                index,
                span,
                bytes,
            } => Op::TableByte {
                base: read(base),
                index: read(index),
                span,
                bytes,
            },
            Self::ByteLogic32(x, m, n) => Op::ByteLogic32(read(x), m, n),
            Self::Multiply32(x, y) => Op::Multiply32(read(x), read(y)),
            Self::XorImmediate(x, k) => Op::XorImmediate(read(x), k),
            Self::OrImmediate(x, k) => Op::OrImmediate(read(x), k),
            Self::Neg32(x) => Op::Neg32(read(x)),
            Self::Not32(x) => Op::Not32(read(x)),
            Self::Field32 { base, offset } => Op::Field32 {
                base: read(base),
                offset,
            },
            Self::DirectCall(va) => Op::DirectCall(va),
            Self::Equal32(a, b) => Op::Equal32(read(a), read(b)),
            Self::Branch {
                zero,
                on_equal,
                taken,
                other,
            } => Op::Branch {
                zero: read(zero),
                on_equal,
                taken,
                other,
            },
            Self::Jump(va) => Op::Jump(va),
            Self::Return => Op::Return,
            Self::Opaque(why) => Op::Opaque(why),
            Self::TestNarrow(a, b, w) => Op::TestNarrow(read(a), read(b), w),
            Self::TestNarrowSign(a, b, w) => Op::TestNarrowSign(read(a), read(b), w),
            Self::TestNarrowImm(a, k, w) => Op::TestNarrowImm(read(a), k, w),
            Self::TestNarrowImmSign(a, k, w) => Op::TestNarrowImmSign(read(a), k, w),
            Self::TestImm32Sign(a, k) => Op::TestImm32Sign(read(a), k),
            Self::TestImm64(a, k) => Op::TestImm64(read(a), k),
            Self::TestImm64Sign(a, k) => Op::TestImm64Sign(read(a), k),
            Self::TestFieldImm {
                base,
                offset,
                bits,
                imm,
                sign,
            } => Op::TestFieldImm {
                base: read(base),
                offset,
                bits,
                imm,
                sign,
            },
            Self::TestFieldReg {
                base,
                offset,
                bits,
                reg,
                sign,
            } => Op::TestFieldReg {
                base: read(base),
                offset,
                bits,
                reg: read(reg),
                sign,
            },
            Self::ZeroExtend64(x, w) => Op::ZeroExtend64(read(x), w),
            Self::SignExtend64(x, w) => Op::SignExtend64(read(x), w),
            Self::TableByte16 {
                base,
                index,
                span,
                bytes,
            } => Op::TableByte16 {
                base: read(base),
                index: read(index),
                span,
                bytes,
            },
            Self::TableWord4 {
                base,
                index,
                span,
                words,
                add,
            } => Op::TableWord4 {
                base: read(base),
                index: read(index),
                span,
                words,
                add: add.map(read),
            },
            Self::ShiftLeftVar32(x, c) => Op::ShiftLeftVar32(read(x), read(c)),
            Self::ShiftRightVar32(x, c) => Op::ShiftRightVar32(read(x), read(c)),
            Self::ShiftArithVar32(x, c) => Op::ShiftArithVar32(read(x), read(c)),
            Self::ShiftArithVar64(x, c) => Op::ShiftArithVar64(read(x), read(c)),
            Self::RotateLeftVar64(x, c) => Op::RotateLeftVar64(read(x), read(c)),
            Self::RotateRightVar64(x, c) => Op::RotateRightVar64(read(x), read(c)),
            Self::BitTestImm32(x, bit) => Op::BitTestImm32(read(x), bit),
            Self::BitTestImm64(x, bit) => Op::BitTestImm64(read(x), bit),
            Self::BitTestReg32(x, bit) => Op::BitTestReg32(read(x), read(bit)),
            Self::BitTestReg64(x, bit) => Op::BitTestReg64(read(x), read(bit)),
            Self::CarryBranch {
                flag,
                on_carry,
                taken,
                other,
            } => Op::CarryBranch {
                flag: read(flag),
                on_carry,
                taken,
                other,
            },
            Self::FloatCopy32(x) => Op::FloatCopy32(read(x)),
            Self::FloatCopy64(x) => Op::FloatCopy64(read(x)),
            Self::FloatZero32 => Op::FloatZero32,
            Self::FloatZero64 => Op::FloatZero64,
            Self::FloatConst32 { span, bits } => Op::FloatConst32 { span, bits },
            Self::FloatConst64 { span, bits } => Op::FloatConst64 { span, bits },
            Self::FloatBin32(op, lhs, rhs) => Op::FloatBin32(op, read(lhs), read(rhs)),
            Self::FloatBin64(op, lhs, rhs) => Op::FloatBin64(op, read(lhs), read(rhs)),
            Self::FloatBinConst32 {
                op,
                lhs,
                span,
                bits,
            } => Op::FloatBinConst32 {
                op,
                lhs: read(lhs),
                span,
                bits,
            },
            Self::FloatBinConst64 {
                op,
                lhs,
                span,
                bits,
            } => Op::FloatBinConst64 {
                op,
                lhs: read(lhs),
                span,
                bits,
            },
            Self::FloatFieldLoad {
                base,
                offset,
                double,
            } => Op::FloatFieldLoad {
                base: read(base),
                offset,
                double,
            },
            Self::FloatFieldStore {
                base,
                offset,
                source,
                double,
            } => Op::FloatFieldStore {
                base: read(base),
                offset,
                source: read(source),
                double,
            },
            Self::FloatStoreStack {
                offset,
                source,
                double,
            } => Op::FloatStoreStack {
                offset,
                source: read(source),
                double,
            },
            Self::FloatReloadStack {
                offset,
                base,
                source,
                double,
            } => Op::FloatReloadStack {
                offset,
                base,
                source: read(source),
                double,
            },
            Self::FloatFromInt {
                src,
                src_wide,
                dst_double,
            } => Op::FloatFromInt {
                src: read(src),
                src_wide,
                dst_double,
            },
            Self::FloatTruncToInt {
                src,
                src_double,
                dst_wide,
            } => Op::FloatTruncToInt {
                src: read(src),
                src_double,
                dst_wide,
            },
            Self::FloatConvert { src, dst_double } => Op::FloatConvert {
                src: read(src),
                dst_double,
            },
            Self::FloatCmp32 { pred, lhs, rhs } => Op::FloatCmp32 {
                pred,
                lhs: read(lhs),
                rhs: read(rhs),
            },
            Self::FloatCmp64 { pred, lhs, rhs } => Op::FloatCmp64 {
                pred,
                lhs: read(lhs),
                rhs: read(rhs),
            },
            Self::FloatCmpBranch {
                cmp,
                pred,
                on_true,
                taken,
                other,
            } => Op::FloatCmpBranch {
                cmp: read(cmp),
                pred,
                on_true,
                taken,
                other,
            },
        }
    }
    pub fn ends_region(&self) -> bool {
        matches!(
            self,
            Self::Opaque(_)
                | Self::DirectCall(_)
                | Self::ImportCallSlot { .. }
                | Self::ImportTailSlot { .. }
                | Self::Jump(_)
                | Self::Return
                | Self::Trap
                | Self::Branch { .. }
                | Self::CmpBranch { .. }
                | Self::CarryBranch { .. }
                | Self::FloatCmpBranch { .. }
                | Self::BorrowBranch { .. }
                | Self::OverflowBranch { .. }
                | Self::ResultBranch { .. }
                | Self::ResultBranch64 { .. }
                | Self::SignBranch64 { .. }
        )
    }
    pub fn flags_unknown(&self) -> bool {
        matches!(
            self,
            Self::Frame { .. }
                | Self::Add64(..)
                | Self::Sub64(..)
                | Self::AddImm64(..)
                | Self::SubImm64(..)
                | Self::Or32(..)
                | Self::And32(..)
                | Self::Multiply32(..)
                | Self::RotateImmediate(..)
                | Self::RotateLeft32(..)
                | Self::RotateRight32(..)
                | Self::RotateLeftVar64(..)
                | Self::RotateRightVar64(..)
                | Self::Product64(..)
                | Self::TableWord { add: Some(_), .. }
                | Self::TableWord4 { add: Some(_), .. }
                | Self::Upper32(..)
                | Self::ByteLogic32(..)
                | Self::Quotient32(..)
                | Self::SelectBelow32(..)
                | Self::Select32(..)
                | Self::Neg32(..)
                | Self::XorImmediate(..)
                | Self::OrImmediate(..)
                | Self::SubImmediate(..)
                | Self::Multiply(..)
                | Self::AndImmediate(..)
                | Self::ShiftLeft(..)
                | Self::ShiftRight(..)
                | Self::ShiftArith32(..)
                | Self::ShiftLeft64(..)
                | Self::ShiftRight64(..)
                | Self::ShiftArith64(..)
                | Self::ShiftLeftVar32(..)
                | Self::ShiftRightVar32(..)
                | Self::ShiftArithVar32(..)
                | Self::ShiftRightVar64(..)
                | Self::ShiftLeftVar64(..)
                | Self::ShiftArithVar64(..)
                | Self::And64(..)
                | Self::Or64(..)
                | Self::Xor64(..)
                | Self::AndImm64(..)
                | Self::OrImm64(..)
                | Self::XorImm64(..)
                | Self::Neg64(..)
                | Self::CallResult { .. }
                | Self::AbiCall { .. }
                | Self::FieldRmw { .. }
                | Self::FieldBinOpReg { .. }
                | Self::StaticTableWord {
                    xor_dst: Some(_),
                    ..
                }
                | Self::StackRmw64 { .. }
                | Self::StackBinOp64 { .. }
                | Self::BorrowMask64(..)
                | Self::Mul64(..)
                | Self::MulImm64(..)
                | Self::Div64(..)
                | Self::Add32(..)
                | Self::AddImmediate(..)
                | Self::Sub32(..)
                | Self::Xor32(..)
        )
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub source: Span,
    pub destination: Option<Slot>,
    pub raw: Op<Slot>,
    pub ssa: Op<Value>,
    pub definition: Option<usize>,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    pub steps: Vec<Step>,
    pub skipped: usize,
}

impl Trace {
    /// Definitions are numbered by step. Each operand must be the most recent
    /// earlier write to its slot, or a block input if no such write exists.
    pub fn valid(&self) -> bool {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ZfKind {
            None,
            Normal,
            BitTest,
            FloatCmp,
        }
        let mut last = [None; 256];
        let mut zf_kind = ZfKind::None;
        let mut stack = super::stack::Slots::default();
        for (i, s) in self.steps.iter().enumerate() {
            if !stack.accept(s.raw, s.destination, i)
                || s.source.len == 0
                || s.source.len > 15
                || matches!(
                    s.raw,
                    Op::ScaledAdd(_, _, scale, _) | Op::ScaledAdd64(_, _, scale, _)
                        if !matches!(scale, 1 | 2 | 4 | 8)
                )
                || matches!(
                    s.raw,
                    Op::IsZero(_)
                        | Op::Borrow32(..)
                        | Op::MulOverflow64(..)
                        | Op::ScaledRemainder32(..)
                        | Op::CallResult { .. }
                        | Op::AbiCall { .. }
                        | Op::SetByteCmp64 { .. }
                        | Op::SelectCmp64 { .. }
                )
                || matches!(s.raw, Op::BorrowBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Sub32(x,_) if x==word))
                || matches!(s.raw, Op::OverflowBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Mul64(..)))
                || matches!(s.raw, Op::ScaleRemainder(q,k) if q!=Slot(0) || !matches!(k,2|3|5|9) || s.destination!=Some(Slot(2)) || i==0 || !matches!(self.steps[i-1].raw,Op::Quotient32(..)))
                || matches!(
                    s.raw,
                    Op::ShiftLeft(_, 32..)
                        | Op::ShiftRight(_, 32..)
                        | Op::ShiftArith32(_, 32..)
                        | Op::ShiftLeft64(_, 64..)
                        | Op::ShiftRight64(_, 64..)
                        | Op::ShiftArith64(_, 64..)
                        | Op::BitTestImm32(_, 32..)
                        | Op::BitTestImm64(_, 64..)
                )
                || matches!(
                    s.raw,
                    Op::TestFieldImm { bits, .. } | Op::TestFieldReg { bits, .. }
                        if !matches!(bits, 8 | 16 | 32 | 64)
                )
                || matches!(
                    s.raw,
                    Op::FieldLoadExt64 { bits, .. } if !matches!(bits, 8 | 16)
                )
                || s.raw.field().is_some_and(|(base, offset, bits)| {
                    offset > 65536 - (bits / 8).max(4) || matches!(base.0, 4 | 16..)
                })
                || matches!(s.raw, Op::RotateImmediate(_, 32..))
                || matches!(s.raw, Op::ResultBranch{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::SubImmediate(..) | Op::AndImmediate(..)))
                || matches!(s.raw, Op::ResultBranch64{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::ShiftArith64(_, 1..) | Op::ShiftRight64(_, 1..) | Op::ShiftLeft64(_, 1..) | Op::SubImm64(..) | Op::Sub64(..) | Op::AddImm64(..) | Op::Add64(..) | Op::AndImm64(..) | Op::And64(..) | Op::Or64(..) | Op::Xor64(..)))
                || matches!(s.raw, Op::SignBranch64{word,..} if i==0 || self.steps[i-1].destination!=Some(word) || !matches!(self.steps[i-1].raw,Op::Add64(..) | Op::Sub64(..) | Op::AddImm64(..) | Op::SubImm64(..) | Op::And64(..) | Op::Or64(..) | Op::Xor64(..) | Op::ShiftArith64(_, 1..)))
                || s.raw.is_predicate() != (s.destination == Some(ZF))
                || matches!(s.raw, Op::TableWord{span,add,..} if span.len!=64 || (add.is_some() && s.destination!=add))
                || matches!(s.raw, Op::TableWord4{span,add,..} if span.len!=16 || (add.is_some() && s.destination!=add))
                || matches!(s.raw, Op::TableByte16{span,..} if span.len!=16)
                || matches!(s.raw, Op::FloatConst32{span,..} | Op::FloatBinConst32{span,..} if span.len!=4)
                || matches!(s.raw, Op::FloatConst64{span,..} | Op::FloatBinConst64{span,..} if span.len!=8)
                || matches!(s.raw, Op::InsertLow(dst,..) | Op::SetByte{dst,..} if s.destination!=Some(dst))
                || matches!(s.raw, Op::SetByte{cond,pred,..} if cond!=ZF || last[16].is_none() || (zf_kind==ZfKind::BitTest && pred.is_some()) || zf_kind==ZfKind::FloatCmp)
                || matches!(s.raw, Op::SelectPred64{cond,yes,no,..} if cond!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal || yes.0>=16 || no.0>=16)
                || matches!(s.raw, Op::CmpBranch{zero,..} if zero!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal)
                || matches!(s.raw, Op::CarryBranch{flag,..} if flag!=ZF || last[16].is_none() || zf_kind!=ZfKind::BitTest)
                || matches!(s.raw, Op::FloatCmpBranch{cmp,..} if cmp!=ZF || last[16].is_none() || zf_kind!=ZfKind::FloatCmp)
                || matches!(s.raw, Op::BorrowMask64(cond) if (cond==ZF && (last[16].is_none() || zf_kind!=ZfKind::Normal)) || (cond!=ZF && (i==0 || !matches!(self.steps[i-1].raw, Op::Neg32(..) | Op::Neg64(..)) || self.steps[i-1].destination != Some(cond))))
                || matches!(s.raw, Op::TableByte{span,..} if span.len!=4)
                || matches!(s.raw, Op::Quotient32(lo,hi,d) if lo!=Slot(0) || hi!=Slot(2) || matches!(d.0,0|2|4|16..) || s.destination!=Some(lo))
                || matches!(s.raw, Op::Div64(lo,hi,d) if lo!=Slot(0) || hi!=Slot(2) || matches!(d.0,0|2|4|16..) || s.destination!=Some(lo))
                || matches!(s.raw, Op::Select32(c,a,b)|Op::Select64(c,a,b) if c!=ZF || ((last[16].is_none() || zf_kind!=ZfKind::Normal) && !(i>=2 && matches!(self.steps[i-1].raw, Op::Select32(..)) && matches!(self.steps[i-2].raw, Op::IndexedEqualReg{..}))) || a.0>=16 || b.0>=16)
                || matches!(s.raw, Op::Branch{zero,..} if zero!=ZF || last[16].is_none() || zf_kind!=ZfKind::Normal)
                || (s.raw.ends_region()
                    || matches!(s.raw, Op::EntryMarker | Op::Padding | Op::Frame { .. }))
                    != s.destination.is_none()
                || (matches!(s.raw, Op::EntryMarker) && i != 0)
                || s.definition != s.destination.map(|_| i)
                || s.raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r))) != s.ssa
                || (s.raw.ends_region() && i + 1 != self.steps.len())
            {
                return false;
            }
            if s.raw.flags_unknown() {
                last[16] = None;
                zf_kind = ZfKind::None;
            }
            if let Some(slot) = s.destination {
                last[slot.0 as usize] = Some(Value::Definition(i));
                if slot == ZF {
                    zf_kind = if s.raw.is_bit_test() {
                        ZfKind::BitTest
                    } else if s.raw.is_float_cmp() {
                        ZfKind::FloatCmp
                    } else {
                        ZfKind::Normal
                    };
                }
            }
        }
        !self.steps.is_empty()
            && (self.skipped == 0
                || matches!(self.steps.last().map(|s| s.raw), Some(Op::Opaque(_))))
    }
}

// These evaluators are test oracles for the pure arithmetic subset only.
// No call, memory operation, jump or input program can be executed here.
#[cfg(test)]
pub(super) mod checks {
    use super::*;
    fn compute(op: Op<u32>) -> Option<u32> {
        Some(match op {
            Op::Constant32(n) | Op::Copy32(n) => n,
            Op::Add32(a, b) => a.wrapping_add(b),
            Op::Sub32(a, b) => a.wrapping_sub(b),
            Op::Xor32(a, b) => a ^ b,
            _ => return None,
        })
    }

    pub fn effects(trace: &Trace, mut regs: [u32; 16]) -> Option<u32> {
        for step in &trace.steps {
            if step.raw == Op::Return {
                return Some(regs[0]);
            }
            let dst = step.destination?.0 as usize;
            regs[dst] = compute(step.raw.map(|r| regs[r.0 as usize]))?;
        }
        None
    }

    pub fn ssa(trace: &Trace, regs: [u32; 16]) -> Option<u32> {
        let mut values = vec![];
        let mut result = regs[0];
        for step in &trace.steps {
            if step.ssa == Op::Return {
                return Some(result);
            }
            let value = compute(step.ssa.map(|r| match r {
                Value::Input(slot) => regs[slot.0 as usize],
                Value::Definition(i) => values[i],
            }))?;
            values.push(value);
            if step.destination == Some(Slot(0)) {
                result = value
            }
        }
        None
    }
}
