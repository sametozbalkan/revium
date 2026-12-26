use super::ops::Op;

impl<T: Copy> Op<T> {
    /// Effects requiring a global proof do not count in partial reports.
    pub fn modeled(self, partial: bool) -> bool {
        !matches!(self, Self::Opaque(_))
            && !(partial
                && matches!(
                    self,
                    Self::StackInput { .. }
                        | Self::StackAddr { .. }
                        | Self::StackLoadBarrier { .. }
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
                        | Self::StaticTableQword { .. }
                        | Self::FloatBinField { .. }
                        | Self::ReadRip64 { .. }
                        | Self::ReadRip32 { .. }
                        | Self::WriteRip32 { .. }
                        | Self::WriteRip64 { .. }
                        | Self::WriteFieldSignedOff { .. }
                        | Self::FieldEqualImmSignedOff { .. }
                        | Self::ImportCallSlot { .. }
                        | Self::ImportTailSlot { .. }
                        | Self::PushArg { .. }
                        | Self::CallResult { .. }
                        | Self::AbiCall { .. }
                        | Self::TestFieldImm { .. }
                        | Self::TestFieldReg { .. }
                        | Self::FloatFieldLoad { .. }
                        | Self::FloatFieldStore { .. }
                        | Self::ZeroFillField16 { .. }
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
        matches!(
            self,
            Self::FloatCmp32 { .. }
                | Self::FloatCmp64 { .. }
                | Self::FloatCmpConst32 { .. }
                | Self::FloatCmpConst64 { .. }
        )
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
                | Self::IndexedLoad {
                    bits: 32,
                    signed: true,
                    ..
                }
                | Self::InsertLane64 { .. }
                | Self::RotateLeftImm64(..)
                | Self::RotateRightImm64(..)
                | Self::StaticTableQword { .. }
                | Self::ScaledIndex64(..)
                | Self::Imul64(..)
                | Self::ReadRip64 { .. }
                | Self::WriteRip64 { .. }
                | Self::WriteFieldSignedOff { bits: 64, .. }
                | Self::Store64 { .. }
                | Self::StoreImm64 { .. }
                | Self::StackAddr { .. }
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
                | Self::ReadStackCanary
                | Self::SubStackCanary(..)
                | Self::XorStackCanary(..)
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
                | Self::TestHighByteImm(..)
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
                | Self::WriteRip32 { .. }
                | Self::WriteRip64 { .. }
                | Self::WriteFieldSignedOff { .. }
                | Self::FieldWriteNarrow { .. }
                | Self::FieldWriteImm { .. }
                | Self::FieldRmw { .. }
                | Self::IndexedStore { .. }
                | Self::FloatFieldStore { .. }
                | Self::ZeroFillField16 { .. }
                | Self::ZeroFillStack16 { .. }
                | Self::StoreImm32 { .. }
                | Self::StoreImm64 { .. }
                | Self::StackRmw32 { .. }
                | Self::StackRmwImm32 { .. }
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
                | Self::FieldEqualImmSignedOff { .. }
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
                | Self::TestHighByteImm(..)
                | Self::TestFieldImm { .. }
                | Self::TestFieldReg { .. }
                | Self::BitTestImm32(..)
                | Self::BitTestImm64(..)
                | Self::BitTestReg32(..)
                | Self::BitTestReg64(..)
                | Self::FloatCmp32 { .. }
                | Self::FloatCmp64 { .. }
                | Self::FloatCmpConst32 { .. }
                | Self::FloatCmpConst64 { .. }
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

    pub fn field_signed(&self) -> Option<(T, i32, u32)> {
        match *self {
            Self::Field64 { base, offset }
            | Self::WriteField64 { base, offset, .. }
            | Self::FieldEqualImm64 { base, offset, .. } => {
                i32::try_from(offset).ok().map(|off| (base, off, 64))
            }
            Self::Field32 { base, offset }
            | Self::WriteField32 { base, offset, .. }
            | Self::FieldEqualImm32 { base, offset, .. } => {
                i32::try_from(offset).ok().map(|off| (base, off, 32))
            }
            Self::SignedField {
                base,
                offset,
                width,
            }
            | Self::NarrowField {
                base,
                offset,
                width,
            } => i32::try_from(offset)
                .ok()
                .map(|off| (base, off, width.bits())),
            Self::WriteFieldSignedOff {
                base, offset, bits, ..
            }
            | Self::FieldEqualImmSignedOff {
                base, offset, bits, ..
            } => Some((base, offset, bits)),
            Self::FieldLoadSignedOff {
                base, offset, bits, ..
            }
            | Self::FieldLoadExt64 {
                base, offset, bits, ..
            }
            | Self::FieldWriteImm {
                base, offset, bits, ..
            }
            | Self::FieldRmw {
                base, offset, bits, ..
            }
            | Self::FieldEqualReg {
                base, offset, bits, ..
            }
            | Self::FieldBinOpReg {
                base, offset, bits, ..
            } => Some((base, offset, u32::from(bits))),
            Self::FieldWriteNarrow {
                base,
                offset,
                width,
                ..
            }
            | Self::FieldEqualImmNarrow {
                base,
                offset,
                width,
                ..
            } => Some((base, offset, width.bits())),
            Self::SignedField32To64 { base, offset }
            | Self::FieldUnsignedLtImm32 { base, offset, .. } => Some((base, offset, 32)),
            Self::ZeroFillField16 { base, offset } => Some((base, offset, 128)),
            Self::FloatBinField {
                base,
                offset,
                double,
                ..
            } => Some((base, offset, if double { 64 } else { 32 })),
            _ => None,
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
                | Self::RotateLeftImm64(..)
                | Self::RotateRightImm64(..)
                | Self::Product64(..)
                | Self::TableWord { add: Some(_), .. }
                | Self::TableWord4 { add: Some(_), .. }
                | Self::Upper32(..)
                | Self::ByteLogic32(..)
                | Self::Quotient32(..)
                | Self::SelectBelow32(..)
                | Self::Neg32(..)
                | Self::XorImmediate(..)
                | Self::OrImmediate(..)
                | Self::SubImmediate(..)
                | Self::Multiply(..)
                | Self::AndImmediate(..)
                | Self::ShiftLeft(_, 1..)
                | Self::ShiftRight(_, 1..)
                | Self::ShiftArith32(_, 1..)
                | Self::ShiftLeft64(_, 1..)
                | Self::ShiftRight64(_, 1..)
                | Self::ShiftArith64(_, 1..)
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
                | Self::StackRmw32 { .. }
                | Self::StackRmwImm32 { .. }
                | Self::StackBinOp32 { .. }
                | Self::SubStackCanary(..)
                | Self::XorStackCanary(..)
                | Self::FloatCmpConst32 { .. }
                | Self::FloatCmpConst64 { .. }
                | Self::BorrowMask64(..)
                | Self::Mul64(..)
                | Self::MulImm64(..)
                | Self::Imul64(..)
                | Self::Div64(..)
                | Self::Add32(..)
                | Self::AddImmediate(..)
                | Self::Sub32(..)
                | Self::Xor32(..)
        )
    }
}
