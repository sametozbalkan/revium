use super::types::{
    CallProvenance, CallSymbol, CmpPred, FloatBinOp, FloatPred, FpType, MemRmwOp, Narrow, Span,
    Stop,
};
use serde::{Deserialize, Serialize};

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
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
        action: crate::semantics::FrameOp,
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
        width: crate::semantics::Width,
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
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_void: bool,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        fp_single_mask: u8,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        pointer_args: u8,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        writes_memory: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unknown_mem_effects: bool,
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
    ReadRip32 {
        va: u64,
    },
    WriteRip32 {
        va: u64,
        src: T,
    },
    WriteRip64 {
        va: u64,
        src: T,
    },
    WriteFieldSignedOff {
        base: T,
        offset: i32,
        bits: u32,
        src: T,
    },
    FieldEqualImmSignedOff {
        base: T,
        offset: i32,
        bits: u32,
        imm: i64,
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
    /// Program-level `cmovcc r64` consuming a different predicate from an already-consumed 32/64-bit `cmp`/`test`.
    SelectCmp64 {
        cmp: T,
        lhs: T,
        rhs: T,
        pred: CmpPred,
        invert: bool,
        yes: T,
        no: T,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cmp_32: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cmp_is_test: bool,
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
        width: crate::semantics::Width,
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
    // R4.18.9 visible, non-pure ELF64 stack-canary ops (`fs:[0x28]` only).
    ReadStackCanary,
    SubStackCanary(T),
    XorStackCanary(T),
    // R4.18.9 32-bit local stack ops (explicit `prev` on RMW for loop SSA & deps).
    StoreImm32 {
        offset: i32,
        value: u32,
    },
    StackRmw32 {
        op: MemRmwOp,
        offset: i32,
        prev: T,
        rhs: T,
    },
    StackRmwImm32 {
        op: MemRmwOp,
        offset: i32,
        prev: T,
        imm: u32,
    },
    StackBinOp32 {
        op: MemRmwOp,
        dst: T,
        offset: i32,
        source: T,
    },
    // R4.18.9 16-byte SIMD zero-initialization ops.
    ZeroFillField16 {
        base: T,
        offset: i32,
    },
    ZeroFillStack16 {
        offset: i32,
    },
    // R4.18.9 scalar compiler idioms.
    SelectPred32 {
        pred: T,
        yes: T,
        no: T,
    },
    /// Trace-level 32-bit `cmovcc r32` consuming a distinct predicate from an already-consumed `cmp`.
    SelectPredCmp32 {
        cond: T,
        pred: CmpPred,
        invert: bool,
        yes: T,
        no: T,
    },
    /// Program-level 32-bit `cmovcc r32` consuming a distinct predicate from an already-consumed 32-bit `cmp`.
    SelectCmp32 {
        cmp: T,
        lhs: T,
        rhs: T,
        pred: CmpPred,
        invert: bool,
        yes: T,
        no: T,
    },
    FloatCmpConst32 {
        pred: FloatPred,
        lhs: T,
        span: Span,
        bits: u32,
    },
    FloatCmpConst64 {
        pred: FloatPred,
        lhs: T,
        span: Span,
        bits: u64,
    },
    // R4.18.15 fixed-offset stack object & per-object escape ops.
    /// Address of a normalized entry-relative stack object (`lea r64, [rsp/rbp+disp]`).
    StackAddr {
        offset: i32,
    },
    /// 64-bit sign-extended immediate store to a normalized stack slot (`mov qword [rsp+disp], imm32`).
    StoreImm64 {
        offset: i32,
        value: i64,
    },
    /// Post-call reload of an escaped stack slot explicitly bound to the clobbering call barrier def.
    StackLoadBarrier {
        offset: i32,
        width: crate::semantics::Width,
        barrier: T,
    },
    // R4.18.17 unified semantics & exact x86-64 lane/rotate/table/FP ops.
    /// Partial-register lane write into a 64-bit GPR preserving all untouched bits.
    /// `(dst & !(((1 << bits) - 1) << dst_shift)) | (((src >> src_shift) & ((1 << bits) - 1)) << dst_shift)`.
    InsertLane64 {
        dst: T,
        src: T,
        dst_shift: u8,
        src_shift: u8,
        bits: u8,
    },
    RotateLeftImm64(T, u8),
    RotateRightImm64(T, u8),
    /// `test ah/bh/ch/dh, imm8` checking `((reg >> 8) & imm8) == 0`.
    TestHighByteImm(T, u8),
    /// 64-bit read from a verified immutable `.rodata`/`.rdata` table (`[idx*8 + table_va]` or `[ro_base + idx*8]`).
    StaticTableQword {
        index: T,
        table_va: u64,
    },
    /// 64-bit scaled-index address calculation without base register (`lea r64, [idx*scale + disp]`).
    ScaledIndex64(T, u32, u64),
    /// 2-operand `imul r64, r64` (low 64 bits; does NOT clobber `rdx`).
    Imul64(T, T),
    /// Scalar SSE binary operation with `[base + offset]` field memory RHS.
    FloatBinField {
        op: FloatBinOp,
        lhs: T,
        base: T,
        offset: i32,
        double: bool,
    },
}
