//! Memory, RIP-relative, field, table, stack, canary, float, and call C99 expression rendering.
use super::*;

impl<'a> Emitter<'a> {
    pub(super) fn render_mem_fp_op(&mut self, op: Op<Use>) -> String {
        use Op::*;
        match op {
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
                if signed && bits == 32 {
                    // `movsxd r64, dword ptr [...]` reads 4 bytes, then sign-extends to 64.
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
            StaticTableQword { index, table_va } => {
                let r = self.read_le_helper(64);
                format!(
                    "{r}((uintptr_t)({table_va:#x}ull + ({} * 8ull)))",
                    self.wide(index)
                )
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
            FloatBinField {
                op,
                lhs,
                base,
                offset,
                double,
            } => {
                let h = self.use_helper(if double {
                    Helper::ReadF64
                } else {
                    Helper::ReadF32
                });
                let sym = fp_bin_sym(op);
                let a = fmt_offset(&self.addr(base), i64::from(offset));
                let lv = if double {
                    self.f64_val(lhs)
                } else {
                    self.f32_val(lhs)
                };
                format!("({lv} {sym} {h}({a}))")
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
}
