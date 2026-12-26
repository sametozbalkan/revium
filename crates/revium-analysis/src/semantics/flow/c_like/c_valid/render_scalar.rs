//! Value/type formatters and scalar/comparison/select C99 expression rendering.
use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn use_helper(&mut self, h: Helper) -> &'static str {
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

    pub(super) fn use_name(&self, u: Use) -> String {
        match u {
            Use::Input(s) => self.params[self.param_by_slot[&s.0]].name.clone(),
            Use::Def(id) => self.var_names[&id].clone(),
        }
    }

    pub(super) fn use_type(&self, u: Use) -> CType {
        match u {
            Use::Input(s) => self.params[self.param_by_slot[&s.0]].c_ty,
            Use::Def(id) => self.var_types[&id],
        }
    }

    pub(super) fn word(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::U32 => name,
            CType::U64 | CType::Uptr => format!("(uint32_t)({name})"),
            CType::Bool => format!("({name} ? 1u : 0u)"),
            CType::F32 | CType::F64 => format!("(uint32_t)({name})"),
            CType::Void => "0u".into(),
        }
    }

    pub(super) fn wide(&self, u: Use) -> String {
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

    pub(super) fn addr(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::Uptr => name,
            CType::U64 | CType::U32 => format!("(uintptr_t)({name})"),
            _ => format!("(uintptr_t)({name})"),
        }
    }

    pub(super) fn raw(&self, u: Use) -> String {
        self.use_name(u)
    }

    pub(super) fn f32_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::F32 => name,
            CType::F64 => format!("(float)({name})"),
            _ => format!("(float)({name})"),
        }
    }

    pub(super) fn f64_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::F64 => name,
            CType::F32 => format!("(double)({name})"),
            _ => format!("(double)({name})"),
        }
    }

    pub(super) fn bool_val(&self, u: Use) -> String {
        let name = self.use_name(u);
        match self.use_type(u) {
            CType::Bool => name,
            CType::F32 | CType::F64 => format!("(({name}) != 0.0)"),
            _ => format!("(({name}) != 0)"),
        }
    }

    pub(super) fn fmt_f64(&mut self, bits: u64) -> String {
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

    pub(super) fn fmt_f32(&mut self, bits: u32) -> String {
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

    pub(super) fn read_le_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::ReadLe8),
            16 => self.use_helper(Helper::ReadLe16),
            32 => self.use_helper(Helper::ReadLe32),
            _ => self.use_helper(Helper::ReadLe64),
        }
    }

    pub(super) fn store_le_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::StoreLe8),
            16 => self.use_helper(Helper::StoreLe16),
            32 => self.use_helper(Helper::StoreLe32),
            _ => self.use_helper(Helper::StoreLe64),
        }
    }

    pub(super) fn sign_extend_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::SignExtendI8),
            16 => self.use_helper(Helper::SignExtendI16),
            32 => self.use_helper(Helper::SignExtendI32),
            _ => self.use_helper(Helper::SignExtendI64),
        }
    }

    pub(super) fn sign_extend_64_from_helper(&mut self, bits: u8) -> &'static str {
        match bits {
            8 => self.use_helper(Helper::SignExtendI64FromI8),
            16 => self.use_helper(Helper::SignExtendI64FromI16),
            32 => self.use_helper(Helper::SignExtendI64FromI32),
            _ => self.use_helper(Helper::SignExtendI64FromI64),
        }
    }

    pub(super) fn fmt_fp_pred(
        &mut self,
        pred: crate::semantics::FloatPred,
        lhs: &str,
        rhs: &str,
    ) -> String {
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

    pub(super) fn render_op(&mut self, op: Op<Use>) -> String {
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
            RotateLeftImm64(x, n) => {
                let h = self.use_helper(Helper::RotateLeft64);
                format!("{h}({}, {n}u)", self.wide(x))
            }
            RotateRightImm64(x, n) => {
                let h = self.use_helper(Helper::RotateRight64);
                format!("{h}({}, {n}u)", self.wide(x))
            }
            Mul64(a, b) | Imul64(a, b) => format!("({} * {})", self.wide(a), self.wide(b)),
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
            ScaledIndex64(y, k, d) => {
                let lhs = if k == 1 {
                    self.wide(y)
                } else {
                    format!("({} * {k}ull)", self.wide(y))
                };
                if d == 0 {
                    lhs
                } else {
                    format!("({lhs} + {d}ull)")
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
            InsertLane64 {
                dst,
                src,
                dst_shift,
                src_shift,
                bits,
            } => {
                let lane_mask = (1u64 << bits) - 1;
                let dst_mask = lane_mask << dst_shift;
                let shifted_src = if src_shift == 0 {
                    format!("({} & {lane_mask:#x}ull)", self.wide(src))
                } else {
                    format!("(({} >> {src_shift}u) & {lane_mask:#x}ull)", self.wide(src))
                };
                let placed = if dst_shift == 0 {
                    shifted_src
                } else {
                    format!("({shifted_src} << {dst_shift}u)")
                };
                format!("(({} & {:#x}ull) | {placed})", self.wide(dst), !dst_mask)
            }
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
            TestHighByteImm(a, m) => {
                format!("((({} >> 8u) & {m:#x}ull) == 0ull)", self.wide(a))
            }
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
                cmp_32,
                cmp_is_test,
                ..
            } => {
                let cond = if cmp_is_test {
                    match (cmp_32, pred) {
                        (true, crate::semantics::ir::CmpPred::Eq) => {
                            format!("({} == 0u)", self.word(lhs))
                        }
                        (false, crate::semantics::ir::CmpPred::Eq) => {
                            format!("({} == 0ull)", self.wide(lhs))
                        }
                        (true, _) => format!("((int32_t)({}) < 0)", self.word(lhs)),
                        (false, _) => format!("((int64_t)({}) < 0ll)", self.wide(lhs)),
                    }
                } else if cmp_32 {
                    fmt_cmp_pred(&self.word(lhs), &self.word(rhs), 32, pred)
                } else {
                    fmt_cmp_pred(&self.wide(lhs), &self.wide(rhs), 64, pred)
                };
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
            other => self.render_mem_fp_op(other),
        }
    }
}
