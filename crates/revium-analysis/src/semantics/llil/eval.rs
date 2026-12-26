//! Offline concrete evaluator for verifying LLIL micro-ops against test
//! vectors and the out-of-tree Wazabin/SLEIGH differential oracle.
//! Never executes analyzed binaries.
use super::*;
use anyhow::Result;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flags {
    pub cf: Option<bool>,
    pub pf: Option<bool>,
    pub zf: Option<bool>,
    pub sf: Option<bool>,
    pub of: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalState {
    pub regs: [u64; 16],
    pub xmm: [u128; 16],
    pub flags: Flags,
    pub fs_base: u64,
    pub gs_base: u64,
    pub mem: BTreeMap<u64, u8>,
    pub mem_reads: Vec<(u64, u8, u64)>,
    pub mem_writes: Vec<(u64, u8, u64)>,
    pub next_ip: Option<u64>,
}

impl EvalState {
    pub fn read_xmm_low64(&self, idx: u8) -> u64 {
        self.xmm[idx as usize] as u64
    }

    pub fn read_xmm_low32(&self, idx: u8) -> u32 {
        self.xmm[idx as usize] as u32
    }

    pub fn write_xmm_low64_zero_hi(&mut self, idx: u8, val: u64) {
        self.xmm[idx as usize] = u128::from(val);
    }

    pub fn write_xmm_low32_zero_hi(&mut self, idx: u8, val: u32) {
        self.xmm[idx as usize] = u128::from(val);
    }

    pub fn write_xmm_low64_preserve_hi(&mut self, idx: u8, val: u64) {
        let hi = self.xmm[idx as usize] & !u128::from(u64::MAX);
        self.xmm[idx as usize] = hi | u128::from(val);
    }

    pub fn write_xmm_low32_preserve_hi(&mut self, idx: u8, val: u32) {
        let hi = self.xmm[idx as usize] & !u128::from(u32::MAX);
        self.xmm[idx as usize] = hi | u128::from(val);
    }

    fn eval_float_operand_bits(&mut self, op: FloatOperand, width_bits: u8) -> Result<u64> {
        match op {
            FloatOperand::Xmm(idx) => {
                anyhow::ensure!(idx < 16, "invalid xmm index {idx}");
                Ok(if width_bits == 64 {
                    self.read_xmm_low64(idx)
                } else {
                    u64::from(self.read_xmm_low32(idx))
                })
            }
            FloatOperand::Mem(addr) => {
                let ea = self.eval_addr(&addr);
                Ok(self.read_mem(ea, width_bits))
            }
        }
    }

    pub fn read_lane(&self, lane: RegLane) -> u64 {
        let v = self.regs[lane.slot as usize];
        if lane.high_byte {
            (v >> 8) & 0xff
        } else {
            match lane.width_bits {
                8 => v & 0xff,
                16 => v & 0xffff,
                32 => v & 0xffff_ffff,
                _ => v,
            }
        }
    }

    pub fn write_lane(&mut self, lane: RegLane, val: u64) {
        let slot = &mut self.regs[lane.slot as usize];
        if lane.high_byte {
            *slot = (*slot & !0xff00) | ((val & 0xff) << 8);
        } else {
            match lane.width_bits {
                8 => *slot = (*slot & !0xff) | (val & 0xff),
                16 => *slot = (*slot & !0xffff) | (val & 0xffff),
                32 => *slot = val & 0xffff_ffff, // x86-64 zero-extends 32-bit writes
                _ => *slot = val,
            }
        }
    }

    pub fn eval_operand(&self, op: LlilOperand) -> u64 {
        match op {
            LlilOperand::Reg(lane) => self.read_lane(lane),
            LlilOperand::Imm(v) => v,
        }
    }

    pub fn eval_addr(&self, addr: &MemExpr) -> u64 {
        self.eval_addr_with_segment(addr, true)
    }

    pub fn eval_addr_with_segment(&self, addr: &MemExpr, apply_segment: bool) -> u64 {
        let seg = if apply_segment {
            match addr.segment {
                Some(SegReg::Fs) => self.fs_base,
                Some(SegReg::Gs) => self.gs_base,
                None => 0,
            }
        } else {
            0
        };
        if let Some(rip) = addr.rip_target {
            return seg.wrapping_add(rip);
        }
        let base = addr.base.map_or(0, |b| self.regs[b as usize]);
        let idx = addr
            .index
            .map_or(0, |(r, s)| self.regs[r as usize].wrapping_mul(s as u64));
        seg.wrapping_add(base)
            .wrapping_add(idx)
            .wrapping_add(addr.disp as u64)
    }

    pub fn read_mem(&mut self, addr: u64, width_bits: u8) -> u64 {
        let bytes = (width_bits / 8) as usize;
        let mut val = 0u64;
        for i in 0..bytes {
            let b = *self.mem.get(&addr.wrapping_add(i as u64)).unwrap_or(&0);
            val |= (b as u64) << (8 * i);
        }
        self.mem_reads.push((addr, width_bits, val));
        val
    }

    pub fn write_mem(&mut self, addr: u64, width_bits: u8, val: u64) {
        let bytes = (width_bits / 8) as usize;
        for i in 0..bytes {
            self.mem
                .insert(addr.wrapping_add(i as u64), ((val >> (8 * i)) & 0xff) as u8);
        }
        self.mem_writes.push((addr, width_bits, val));
    }

    fn mask(width_bits: u8) -> u64 {
        if width_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << width_bits) - 1
        }
    }

    fn sign_bit(width_bits: u8) -> u64 {
        1u64 << (width_bits - 1)
    }

    fn sign_extend(val: u64, from_bits: u8) -> u64 {
        match from_bits {
            8 => val as u8 as i8 as i64 as u64,
            16 => val as u16 as i16 as i64 as u64,
            32 => val as u32 as i32 as i64 as u64,
            _ => val,
        }
    }

    fn parity(val: u64) -> bool {
        ((val as u8).count_ones() & 1) == 0
    }

    fn eval_cond(&self, cond: CondCode) -> Option<bool> {
        let zf = self.flags.zf;
        let cf = self.flags.cf;
        let sf = self.flags.sf;
        let of = self.flags.of;
        let pf = self.flags.pf;
        match cond {
            CondCode::E => zf,
            CondCode::Ne => zf.map(|v| !v),
            CondCode::B => cf,
            CondCode::Ae => cf.map(|v| !v),
            CondCode::Be => Some(cf? || zf?),
            CondCode::A => Some(!cf? && !zf?),
            CondCode::L => Some(sf? != of?),
            CondCode::Ge => Some(sf? == of?),
            CondCode::Le => Some(zf? || (sf? != of?)),
            CondCode::G => Some(!zf? && (sf? == of?)),
            CondCode::S => sf,
            CondCode::Ns => sf.map(|v| !v),
            CondCode::O => of,
            CondCode::No => of.map(|v| !v),
            CondCode::P => pf,
            CondCode::Np => pf.map(|v| !v),
        }
    }

    fn set_szp(&mut self, res: u64, width_bits: u8) {
        let m = Self::mask(width_bits);
        let r = res & m;
        self.flags.zf = Some(r == 0);
        self.flags.sf = Some((r & Self::sign_bit(width_bits)) != 0);
        self.flags.pf = Some(Self::parity(r));
    }

    fn apply_binop(
        &mut self,
        op: LlilBinOp,
        lhs: u64,
        rhs: u64,
        width_bits: u8,
        sets_flags: bool,
    ) -> u64 {
        let m = Self::mask(width_bits);
        let a = lhs & m;
        let b = rhs & m;
        let sbit = Self::sign_bit(width_bits);
        match op {
            LlilBinOp::Add => {
                let wide = (a as u128) + (b as u128);
                let res = (wide as u64) & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    self.flags.cf = Some((wide >> width_bits) != 0);
                    self.flags.of = Some((((a ^ res) & (b ^ res)) & sbit) != 0);
                }
                res
            }
            LlilBinOp::Sub => {
                let res = a.wrapping_sub(b) & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    self.flags.cf = Some(a < b);
                    self.flags.of = Some((((a ^ b) & (a ^ res)) & sbit) != 0);
                }
                res
            }
            LlilBinOp::And => {
                let res = (a & b) & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    self.flags.cf = Some(false);
                    self.flags.of = Some(false);
                }
                res
            }
            LlilBinOp::Or => {
                let res = (a | b) & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    self.flags.cf = Some(false);
                    self.flags.of = Some(false);
                }
                res
            }
            LlilBinOp::Xor => {
                let res = (a ^ b) & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    self.flags.cf = Some(false);
                    self.flags.of = Some(false);
                }
                res
            }
            LlilBinOp::Shl => {
                let count_mask = if width_bits == 64 { 63 } else { 31 };
                let count = (rhs as u32) & count_mask;
                if count == 0 {
                    return a;
                }
                let res = if count >= width_bits as u32 {
                    0
                } else {
                    a.wrapping_shl(count) & m
                };
                if sets_flags {
                    self.set_szp(res, width_bits);
                    if count <= width_bits as u32 {
                        let cf = ((a >> (width_bits as u32 - count)) & 1) != 0;
                        self.flags.cf = Some(cf);
                        self.flags.of = if count == 1 {
                            Some(((res & sbit) != 0) ^ cf)
                        } else {
                            None
                        };
                    } else {
                        self.flags.cf = None;
                        self.flags.of = None;
                    }
                }
                res
            }
            LlilBinOp::Shr => {
                let count_mask = if width_bits == 64 { 63 } else { 31 };
                let count = (rhs as u32) & count_mask;
                if count == 0 {
                    return a;
                }
                let res = if count >= width_bits as u32 {
                    0
                } else {
                    (a >> count) & m
                };
                if sets_flags {
                    self.set_szp(res, width_bits);
                    if count <= width_bits as u32 {
                        self.flags.cf = Some(((a >> (count - 1)) & 1) != 0);
                        self.flags.of = if count == 1 {
                            Some((a & sbit) != 0)
                        } else {
                            None
                        };
                    } else {
                        self.flags.cf = None;
                        self.flags.of = None;
                    }
                }
                res
            }
            LlilBinOp::Sar => {
                let count_mask = if width_bits == 64 { 63 } else { 31 };
                let count = (rhs as u32) & count_mask;
                if count == 0 {
                    return a;
                }
                let sa = Self::sign_extend(a, width_bits) as i64;
                let shift = count.min(63);
                let res = (sa >> shift) as u64 & m;
                if sets_flags {
                    self.set_szp(res, width_bits);
                    if count <= width_bits as u32 {
                        self.flags.cf = Some(((sa >> (count - 1)) & 1) != 0);
                        self.flags.of = if count == 1 { Some(false) } else { None };
                    } else {
                        self.flags.cf = Some(sa < 0);
                        self.flags.of = None;
                    }
                }
                res
            }
            LlilBinOp::Rol => {
                let count_mask = if width_bits == 64 { 63 } else { 31 };
                let count = ((rhs as u32) & count_mask) % (width_bits as u32);
                let res = if count == 0 {
                    a
                } else {
                    ((a << count) | (a >> (width_bits as u32 - count))) & m
                };
                if sets_flags && ((rhs as u32) & count_mask) != 0 {
                    let cf = (res & 1) != 0;
                    self.flags.cf = Some(cf);
                    self.flags.of = if ((rhs as u32) & count_mask) == 1 {
                        Some(((res & sbit) != 0) ^ cf)
                    } else {
                        None
                    };
                }
                res
            }
            LlilBinOp::Ror => {
                let count_mask = if width_bits == 64 { 63 } else { 31 };
                let count = ((rhs as u32) & count_mask) % (width_bits as u32);
                let res = if count == 0 {
                    a
                } else {
                    ((a >> count) | (a << (width_bits as u32 - count))) & m
                };
                if sets_flags && ((rhs as u32) & count_mask) != 0 {
                    let cf = (res & sbit) != 0;
                    self.flags.cf = Some(cf);
                    self.flags.of = if ((rhs as u32) & count_mask) == 1 {
                        Some(cf ^ (((res >> (width_bits - 2)) & 1) != 0))
                    } else {
                        None
                    };
                }
                res
            }
            LlilBinOp::Imul => {
                let sa = Self::sign_extend(a, width_bits) as i64 as i128;
                let sb = Self::sign_extend(b, width_bits) as i64 as i128;
                let prod = sa * sb;
                let res = (prod as u64) & m;
                if sets_flags {
                    let truncated = Self::sign_extend(res, width_bits) as i64 as i128;
                    let ov = prod != truncated;
                    self.flags.cf = Some(ov);
                    self.flags.of = Some(ov);
                    self.flags.sf = None;
                    self.flags.zf = None;
                    self.flags.pf = None;
                }
                res
            }
        }
    }

    /// Step one lifted LLIL operation. Returns `Ok(true)` if modeled and
    /// applied, `Ok(false)` if it is an `OpaqueEffect` barrier (which
    /// invalidates flags and leaves concrete opaque outputs undefined).
    pub fn step(&mut self, op: &LlilOp) -> Result<bool> {
        match &op.kind {
            LlilKind::Nop | LlilKind::EntryMarker => Ok(true),
            LlilKind::Const { dst, value } => {
                self.write_lane(*dst, *value);
                Ok(true)
            }
            LlilKind::Move { dst, src } => {
                let v = self.read_lane(*src);
                self.write_lane(*dst, v);
                Ok(true)
            }
            LlilKind::ZeroExt { dst, src } => {
                let v = self.read_lane(*src);
                self.write_lane(*dst, v);
                Ok(true)
            }
            LlilKind::SignExt { dst, src } => {
                let v = Self::sign_extend(self.read_lane(*src), src.width_bits);
                self.write_lane(*dst, v);
                Ok(true)
            }
            LlilKind::BinOp {
                op,
                dst,
                lhs,
                rhs,
                sets_flags,
            } => {
                let a = self.eval_operand(*lhs);
                let b = self.eval_operand(*rhs);
                let res = self.apply_binop(*op, a, b, dst.width_bits, *sets_flags);
                self.write_lane(*dst, res);
                Ok(true)
            }
            LlilKind::UnaryOp {
                op,
                dst,
                src,
                sets_flags,
            } => {
                let a = self.read_lane(*src);
                let res = match op {
                    LlilUnaryOp::Neg => {
                        self.apply_binop(LlilBinOp::Sub, 0, a, dst.width_bits, *sets_flags)
                    }
                    LlilUnaryOp::Not => (!a) & Self::mask(dst.width_bits),
                };
                self.write_lane(*dst, res);
                Ok(true)
            }
            LlilKind::Compare {
                is_test,
                lhs,
                rhs,
                width_bits,
            } => {
                let a = self.eval_operand(*lhs);
                let b = self.eval_operand(*rhs);
                let bop = if *is_test {
                    LlilBinOp::And
                } else {
                    LlilBinOp::Sub
                };
                let _ = self.apply_binop(bop, a, b, *width_bits, true);
                Ok(true)
            }
            LlilKind::CondMove { cond, dst, src } => {
                let taken = self
                    .eval_cond(*cond)
                    .ok_or_else(|| anyhow::anyhow!("undefined flag for cmov"))?;
                if taken {
                    let v = self.read_lane(*src);
                    self.write_lane(*dst, v);
                } else if dst.width_bits == 32 {
                    // Intel/AMD x86-64 architectural rule: 32-bit CMOVcc zeroes
                    // the upper 32 bits of the destination even when condition is false!
                    let cur = self.read_lane(*dst);
                    self.write_lane(*dst, cur);
                }
                Ok(true)
            }
            LlilKind::EffectiveAddr { dst, addr } => {
                // x86-64 LEA computes the effective address ignoring segment bases.
                let ea = self.eval_addr_with_segment(addr, false);
                self.write_lane(*dst, ea);
                Ok(true)
            }
            LlilKind::Load {
                dst,
                addr,
                width_bits,
                sign_extend,
            } => {
                let ea = self.eval_addr(addr);
                let raw = self.read_mem(ea, *width_bits);
                let val = if *sign_extend {
                    Self::sign_extend(raw, *width_bits)
                } else {
                    raw
                };
                self.write_lane(*dst, val);
                Ok(true)
            }
            LlilKind::Store {
                addr,
                src,
                width_bits,
            } => {
                let ea = self.eval_addr(addr);
                let val = self.eval_operand(*src) & Self::mask(*width_bits);
                self.write_mem(ea, *width_bits, val);
                Ok(true)
            }
            LlilKind::FloatStore {
                addr,
                src_xmm,
                width_bits,
            } => {
                anyhow::ensure!(
                    *src_xmm < 16 && matches!(*width_bits, 32 | 64),
                    "invalid FloatStore operands: xmm{src_xmm}, width {width_bits}"
                );
                let ea = self.eval_addr(addr);
                let val = if *width_bits == 64 {
                    self.read_xmm_low64(*src_xmm)
                } else {
                    u64::from(self.read_xmm_low32(*src_xmm))
                };
                self.write_mem(ea, *width_bits, val);
                Ok(true)
            }
            LlilKind::FloatLoad {
                dst_xmm,
                addr,
                width_bits,
            } => {
                anyhow::ensure!(
                    *dst_xmm < 16 && matches!(*width_bits, 32 | 64),
                    "invalid FloatLoad operands: xmm{dst_xmm}, width {width_bits}"
                );
                let ea = self.eval_addr(addr);
                let raw = self.read_mem(ea, *width_bits);
                if *width_bits == 64 {
                    self.write_xmm_low64_zero_hi(*dst_xmm, raw);
                } else {
                    self.write_xmm_low32_zero_hi(*dst_xmm, raw as u32);
                }
                Ok(true)
            }
            LlilKind::FloatMove {
                dst_xmm,
                src_xmm,
                width_bits,
            } => {
                anyhow::ensure!(
                    *dst_xmm < 16 && *src_xmm < 16 && matches!(*width_bits, 32 | 64),
                    "invalid FloatMove operands: xmm{dst_xmm}, xmm{src_xmm}, width {width_bits}"
                );
                if *width_bits == 64 {
                    let v = self.read_xmm_low64(*src_xmm);
                    self.write_xmm_low64_preserve_hi(*dst_xmm, v);
                } else {
                    let v = self.read_xmm_low32(*src_xmm);
                    self.write_xmm_low32_preserve_hi(*dst_xmm, v);
                }
                Ok(true)
            }
            LlilKind::FloatZero { dst_xmm } => {
                anyhow::ensure!(*dst_xmm < 16, "invalid FloatZero xmm{dst_xmm}");
                self.xmm[*dst_xmm as usize] = 0;
                Ok(true)
            }
            LlilKind::VectorStore {
                addr,
                src_xmm,
                width_bits,
                aligned,
            } => {
                anyhow::ensure!(
                    *src_xmm < 16 && *width_bits == 128,
                    "invalid VectorStore operands: xmm{src_xmm}, width {width_bits}"
                );
                let ea = self.eval_addr(addr);
                if *aligned {
                    anyhow::ensure!(ea & 0xf == 0, "unaligned 128-bit VectorStore at {ea:#x}");
                }
                let val = self.xmm[*src_xmm as usize];
                for i in 0..16u64 {
                    self.mem
                        .insert(ea.wrapping_add(i), ((val >> (8 * i)) & 0xff) as u8);
                }
                self.mem_writes.push((ea, 64, val as u64));
                self.mem_writes
                    .push((ea.wrapping_add(8), 64, (val >> 64) as u64));
                Ok(true)
            }
            LlilKind::FloatBinOp {
                dst_xmm,
                op,
                rhs,
                width_bits,
            } => {
                anyhow::ensure!(
                    *dst_xmm < 16 && matches!(*width_bits, 32 | 64),
                    "invalid FloatBinOp operands: xmm{dst_xmm}, width {width_bits}"
                );
                let rhs_bits = self.eval_float_operand_bits(*rhs, *width_bits)?;
                if *width_bits == 64 {
                    let a = f64::from_bits(self.read_xmm_low64(*dst_xmm));
                    let b = f64::from_bits(rhs_bits);
                    let r = match op {
                        FloatBinOpKind::Add => a + b,
                        FloatBinOpKind::Sub => a - b,
                        FloatBinOpKind::Mul => a * b,
                        FloatBinOpKind::Div => a / b,
                    };
                    self.write_xmm_low64_preserve_hi(*dst_xmm, r.to_bits());
                } else {
                    let a = f32::from_bits(self.read_xmm_low32(*dst_xmm));
                    let b = f32::from_bits(rhs_bits as u32);
                    let r = match op {
                        FloatBinOpKind::Add => a + b,
                        FloatBinOpKind::Sub => a - b,
                        FloatBinOpKind::Mul => a * b,
                        FloatBinOpKind::Div => a / b,
                    };
                    self.write_xmm_low32_preserve_hi(*dst_xmm, r.to_bits());
                }
                Ok(true)
            }
            LlilKind::FloatCompare {
                lhs_xmm,
                rhs,
                width_bits,
                ..
            } => {
                anyhow::ensure!(
                    *lhs_xmm < 16 && matches!(*width_bits, 32 | 64),
                    "invalid FloatCompare operands: xmm{lhs_xmm}, width {width_bits}"
                );
                let rhs_bits = self.eval_float_operand_bits(*rhs, *width_bits)?;
                let (unordered, lt, eq) = if *width_bits == 64 {
                    let a = f64::from_bits(self.read_xmm_low64(*lhs_xmm));
                    let b = f64::from_bits(rhs_bits);
                    (a.is_nan() || b.is_nan(), a < b, a == b)
                } else {
                    let a = f32::from_bits(self.read_xmm_low32(*lhs_xmm));
                    let b = f32::from_bits(rhs_bits as u32);
                    (a.is_nan() || b.is_nan(), a < b, a == b)
                };
                if unordered {
                    self.flags.zf = Some(true);
                    self.flags.pf = Some(true);
                    self.flags.cf = Some(true);
                } else if lt {
                    self.flags.zf = Some(false);
                    self.flags.pf = Some(false);
                    self.flags.cf = Some(true);
                } else if eq {
                    self.flags.zf = Some(true);
                    self.flags.pf = Some(false);
                    self.flags.cf = Some(false);
                } else {
                    self.flags.zf = Some(false);
                    self.flags.pf = Some(false);
                    self.flags.cf = Some(false);
                }
                self.flags.of = Some(false);
                self.flags.sf = Some(false);
                Ok(true)
            }
            LlilKind::IntToFloat {
                dst_xmm,
                src,
                src_width_bits,
                dst_width_bits,
            } => {
                anyhow::ensure!(
                    *dst_xmm < 16
                        && matches!(*src_width_bits, 32 | 64)
                        && matches!(*dst_width_bits, 32 | 64),
                    "invalid IntToFloat operands"
                );
                let raw = self.eval_operand(*src);
                let signed = if *src_width_bits == 64 {
                    raw as i64
                } else {
                    raw as u32 as i32 as i64
                };
                if *dst_width_bits == 64 {
                    let r = signed as f64;
                    self.write_xmm_low64_preserve_hi(*dst_xmm, r.to_bits());
                } else {
                    let r = signed as f32;
                    self.write_xmm_low32_preserve_hi(*dst_xmm, r.to_bits());
                }
                Ok(true)
            }
            LlilKind::FloatToIntTrunc {
                dst,
                src,
                src_width_bits,
                dst_width_bits,
            } => {
                anyhow::ensure!(
                    matches!(*src_width_bits, 32 | 64) && matches!(*dst_width_bits, 32 | 64),
                    "invalid FloatToIntTrunc operands"
                );
                let raw = self.eval_float_operand_bits(*src, *src_width_bits)?;
                let f = if *src_width_bits == 64 {
                    f64::from_bits(raw)
                } else {
                    f64::from(f32::from_bits(raw as u32))
                };
                let t = f.trunc();
                let res = if *dst_width_bits == 32 {
                    if !t.is_finite() || t < f64::from(i32::MIN) || t > f64::from(i32::MAX) {
                        0x8000_0000u64
                    } else {
                        u64::from(t as i32 as u32)
                    }
                } else if !t.is_finite()
                    || t < -9_223_372_036_854_775_808.0_f64
                    || t >= 9_223_372_036_854_775_808.0_f64
                {
                    i64::MIN as u64
                } else {
                    (t as i64) as u64
                };
                self.write_lane(*dst, res);
                Ok(true)
            }
            LlilKind::BinOpFromMem {
                op,
                dst,
                addr,
                width_bits,
                sets_flags,
            } => {
                let ea = self.eval_addr(addr);
                let b = self.read_mem(ea, *width_bits);
                let a = self.read_lane(*dst);
                let res = self.apply_binop(*op, a, b, *width_bits, *sets_flags);
                self.write_lane(*dst, res);
                Ok(true)
            }
            LlilKind::CarryBinOp {
                op,
                dst,
                rhs,
                width_bits,
            } => {
                let cf_in = self
                    .flags
                    .cf
                    .ok_or_else(|| anyhow::anyhow!("undefined CF for adc/sbb"))?
                    as u128;
                let m = Self::mask(*width_bits);
                let sbit = Self::sign_bit(*width_bits);
                let a = self.read_lane(*dst) & m;
                let b = self.eval_operand(*rhs) & m;
                let (res, cf_out, of_out) = match op {
                    CarryOp::Adc => {
                        let wide = u128::from(a) + u128::from(b) + cf_in;
                        let r = (wide as u64) & m;
                        (
                            r,
                            (wide >> *width_bits) != 0,
                            (((a ^ r) & (b ^ r)) & sbit) != 0,
                        )
                    }
                    CarryOp::Sbb => {
                        let wide_b = u128::from(b) + cf_in;
                        let r = (u128::from(a).wrapping_sub(wide_b) as u64) & m;
                        (r, u128::from(a) < wide_b, (((a ^ b) & (a ^ r)) & sbit) != 0)
                    }
                };
                self.set_szp(res, *width_bits);
                self.flags.cf = Some(cf_out);
                self.flags.of = Some(of_out);
                self.write_lane(*dst, res);
                Ok(true)
            }
            LlilKind::SignExtSplit {
                src_width_bits,
                writes_rdx,
            } => {
                match (*src_width_bits, *writes_rdx) {
                    (8, false) => {
                        let v = self.regs[0] as u8 as i8 as i16 as u16 as u64;
                        self.regs[0] = (self.regs[0] & !0xffff) | v;
                    }
                    (16, false) => {
                        let v = self.regs[0] as u16 as i16 as i32 as u32 as u64;
                        self.regs[0] = v;
                    }
                    (32, false) => {
                        let v = self.regs[0] as u32 as i32 as i64 as u64;
                        self.regs[0] = v;
                    }
                    (16, true) => {
                        let hi = if (self.regs[0] as i16) < 0 {
                            0xffffu64
                        } else {
                            0u64
                        };
                        self.regs[2] = (self.regs[2] & !0xffff) | hi;
                    }
                    (32, true) => {
                        let hi = if (self.regs[0] as i32) < 0 {
                            0xffff_ffffu64
                        } else {
                            0u64
                        };
                        self.regs[2] = hi;
                    }
                    (64, true) => {
                        self.regs[2] = if (self.regs[0] as i64) < 0 {
                            u64::MAX
                        } else {
                            0
                        };
                    }
                    _ => anyhow::bail!(
                        "invalid SignExtSplit: src_width_bits={src_width_bits}, writes_rdx={writes_rdx}"
                    ),
                }
                Ok(true)
            }
            LlilKind::WideningMul {
                src,
                signed,
                width_bits,
            } => {
                let b = self.eval_operand(*src);
                let ov = match (*width_bits, *signed) {
                    (8, false) => {
                        let prod = (self.regs[0] & 0xff) * (b & 0xff);
                        self.regs[0] = (self.regs[0] & !0xffff) | (prod & 0xffff);
                        (prod >> 8) != 0
                    }
                    (8, true) => {
                        let prod = (self.regs[0] as u8 as i8 as i16) * (b as u8 as i8 as i16);
                        self.regs[0] = (self.regs[0] & !0xffff) | u64::from(prod as u16);
                        i16::from(prod as i8) != prod
                    }
                    (16, false) => {
                        let prod = (self.regs[0] & 0xffff) * (b & 0xffff);
                        self.regs[0] = (self.regs[0] & !0xffff) | (prod & 0xffff);
                        self.regs[2] = (self.regs[2] & !0xffff) | ((prod >> 16) & 0xffff);
                        (prod >> 16) != 0
                    }
                    (16, true) => {
                        let prod = (self.regs[0] as u16 as i16 as i32) * (b as u16 as i16 as i32);
                        let lo = prod as u16;
                        let hi = ((prod as u32) >> 16) as u16;
                        self.regs[0] = (self.regs[0] & !0xffff) | u64::from(lo);
                        self.regs[2] = (self.regs[2] & !0xffff) | u64::from(hi);
                        i32::from(lo as i16) != prod
                    }
                    (32, false) => {
                        let prod = (self.regs[0] & 0xffff_ffff) * (b & 0xffff_ffff);
                        self.regs[0] = prod & 0xffff_ffff;
                        self.regs[2] = prod >> 32;
                        (prod >> 32) != 0
                    }
                    (32, true) => {
                        let prod = (self.regs[0] as u32 as i32 as i64) * (b as u32 as i32 as i64);
                        let lo = prod as u32;
                        let hi = ((prod as u64) >> 32) as u32;
                        self.regs[0] = u64::from(lo);
                        self.regs[2] = u64::from(hi);
                        i64::from(lo as i32) != prod
                    }
                    (64, false) => {
                        let prod = u128::from(self.regs[0]) * u128::from(b);
                        let lo = prod as u64;
                        let hi = (prod >> 64) as u64;
                        self.regs[0] = lo;
                        self.regs[2] = hi;
                        hi != 0
                    }
                    (64, true) => {
                        let prod = i128::from(self.regs[0] as i64) * i128::from(b as i64);
                        let lo = prod as u64;
                        let hi = ((prod as u128) >> 64) as u64;
                        self.regs[0] = lo;
                        self.regs[2] = hi;
                        i128::from(lo as i64) != prod
                    }
                    _ => anyhow::bail!("invalid WideningMul width {width_bits}"),
                };
                self.flags.cf = Some(ov);
                self.flags.of = Some(ov);
                self.flags.sf = None;
                self.flags.zf = None;
                self.flags.pf = None;
                Ok(true)
            }
            LlilKind::DivRem {
                divisor,
                signed,
                width_bits,
            } => {
                let d_raw = self.eval_operand(*divisor) & Self::mask(*width_bits);
                anyhow::ensure!(d_raw != 0, "division by zero in DivRem");
                match (*width_bits, *signed) {
                    (64, false) => {
                        let num = (u128::from(self.regs[2]) << 64) | u128::from(self.regs[0]);
                        let den = u128::from(d_raw);
                        let q = num / den;
                        let r = num % den;
                        anyhow::ensure!(q <= u128::from(u64::MAX), "unsigned 64-bit div overflow");
                        self.regs[0] = q as u64;
                        self.regs[2] = r as u64;
                    }
                    (64, true) => {
                        let num =
                            ((u128::from(self.regs[2]) << 64) | u128::from(self.regs[0])) as i128;
                        let den = i128::from(d_raw as i64);
                        anyhow::ensure!(
                            !(num == i128::MIN && den == -1),
                            "signed 64-bit idiv overflow"
                        );
                        let q = num / den;
                        let r = num % den;
                        anyhow::ensure!(
                            q >= i128::from(i64::MIN) && q <= i128::from(i64::MAX),
                            "signed 64-bit idiv quotient overflow"
                        );
                        self.regs[0] = q as i64 as u64;
                        self.regs[2] = r as i64 as u64;
                    }
                    (32, false) => {
                        let num =
                            ((self.regs[2] & 0xffff_ffff) << 32) | (self.regs[0] & 0xffff_ffff);
                        let q = num / d_raw;
                        let r = num % d_raw;
                        anyhow::ensure!(q <= u64::from(u32::MAX), "unsigned 32-bit div overflow");
                        self.regs[0] = q;
                        self.regs[2] = r;
                    }
                    (32, true) => {
                        let num = (((self.regs[2] & 0xffff_ffff) << 32)
                            | (self.regs[0] & 0xffff_ffff))
                            as i64;
                        let den = i64::from(d_raw as u32 as i32);
                        anyhow::ensure!(
                            !(num == i64::MIN && den == -1),
                            "signed 32-bit idiv overflow"
                        );
                        let q = num / den;
                        let r = num % den;
                        anyhow::ensure!(
                            q >= i64::from(i32::MIN) && q <= i64::from(i32::MAX),
                            "signed 32-bit idiv quotient overflow"
                        );
                        self.regs[0] = u64::from(q as i32 as u32);
                        self.regs[2] = u64::from(r as i32 as u32);
                    }
                    (16, false) => {
                        let num = ((self.regs[2] & 0xffff) << 16) | (self.regs[0] & 0xffff);
                        let q = num / d_raw;
                        let r = num % d_raw;
                        anyhow::ensure!(q <= u64::from(u16::MAX), "unsigned 16-bit div overflow");
                        self.regs[0] = (self.regs[0] & !0xffff) | q;
                        self.regs[2] = (self.regs[2] & !0xffff) | r;
                    }
                    (16, true) => {
                        let num = (((self.regs[2] & 0xffff) << 16) | (self.regs[0] & 0xffff)) as u32
                            as i32;
                        let den = i32::from(d_raw as u16 as i16);
                        anyhow::ensure!(
                            !(num == i32::MIN && den == -1),
                            "signed 16-bit idiv overflow"
                        );
                        let q = num / den;
                        let r = num % den;
                        anyhow::ensure!(
                            q >= i32::from(i16::MIN) && q <= i32::from(i16::MAX),
                            "signed 16-bit idiv quotient overflow"
                        );
                        self.regs[0] = (self.regs[0] & !0xffff) | u64::from(q as i16 as u16);
                        self.regs[2] = (self.regs[2] & !0xffff) | u64::from(r as i16 as u16);
                    }
                    (8, false) => {
                        let num = self.regs[0] & 0xffff;
                        let q = num / d_raw;
                        let r = num % d_raw;
                        anyhow::ensure!(q <= u64::from(u8::MAX), "unsigned 8-bit div overflow");
                        self.regs[0] = (self.regs[0] & !0xffff) | q | (r << 8);
                    }
                    (8, true) => {
                        let num = self.regs[0] as u16 as i16;
                        let den = i16::from(d_raw as u8 as i8);
                        anyhow::ensure!(
                            !(num == i16::MIN && den == -1),
                            "signed 8-bit idiv overflow"
                        );
                        let q = num / den;
                        let r = num % den;
                        anyhow::ensure!(
                            q >= i16::from(i8::MIN) && q <= i16::from(i8::MAX),
                            "signed 8-bit idiv quotient overflow"
                        );
                        self.regs[0] = (self.regs[0] & !0xffff)
                            | u64::from(q as i8 as u8)
                            | (u64::from(r as i8 as u8) << 8);
                    }
                    _ => anyhow::bail!("invalid DivRem width {width_bits}"),
                }
                self.flags = Flags::default();
                Ok(true)
            }
            LlilKind::MemTest {
                addr,
                rhs,
                width_bits,
            } => {
                let ea = self.eval_addr(addr);
                let cur = self.read_mem(ea, *width_bits);
                let b = self.eval_operand(*rhs);
                let _ = self.apply_binop(LlilBinOp::And, cur, b, *width_bits, true);
                Ok(true)
            }
            LlilKind::MemBinOp {
                op,
                addr,
                rhs,
                width_bits,
                sets_flags,
            } => {
                let ea = self.eval_addr(addr);
                let cur = self.read_mem(ea, *width_bits);
                let b = self.eval_operand(*rhs);
                let res = self.apply_binop(*op, cur, b, *width_bits, *sets_flags);
                self.write_mem(ea, *width_bits, res);
                Ok(true)
            }
            LlilKind::MemCompare {
                addr,
                rhs,
                width_bits,
                reg_lhs,
            } => {
                let ea = self.eval_addr(addr);
                let cur = self.read_mem(ea, *width_bits);
                let b = self.eval_operand(*rhs);
                if *reg_lhs {
                    let _ = self.apply_binop(LlilBinOp::Sub, b, cur, *width_bits, true);
                } else {
                    let _ = self.apply_binop(LlilBinOp::Sub, cur, b, *width_bits, true);
                }
                Ok(true)
            }
            LlilKind::SetCond { cond, dst } => {
                let taken = self
                    .eval_cond(*cond)
                    .ok_or_else(|| anyhow::anyhow!("undefined flag for setcc"))?;
                self.write_lane(*dst, u64::from(taken));
                Ok(true)
            }
            LlilKind::BitTest {
                base,
                bit,
                width_bits,
            } => {
                let a = self.eval_operand(*base);
                let b = self.eval_operand(*bit);
                let idx = (b & u64::from(width_bits.saturating_sub(1))) as u32;
                let cf = ((a >> idx) & 1) != 0;
                self.flags.cf = Some(cf);
                self.flags.of = None;
                self.flags.sf = None;
                self.flags.zf = None;
                Ok(true)
            }
            LlilKind::Push { src, width_bits } => {
                let val = self.eval_operand(*src);
                let new_sp = self.regs[4].wrapping_sub((*width_bits / 8) as u64);
                self.regs[4] = new_sp;
                self.write_mem(new_sp, *width_bits, val);
                Ok(true)
            }
            LlilKind::Pop { dst, width_bits } => {
                let sp = self.regs[4];
                let val = self.read_mem(sp, *width_bits);
                self.regs[4] = sp.wrapping_add((*width_bits / 8) as u64);
                self.write_lane(*dst, val);
                Ok(true)
            }
            LlilKind::CondBranch {
                cond,
                taken,
                fallthrough,
            } => {
                let cond_val = self
                    .eval_cond(*cond)
                    .ok_or_else(|| anyhow::anyhow!("undefined flag for branch"))?;
                self.next_ip = Some(if cond_val { *taken } else { *fallthrough });
                Ok(true)
            }
            LlilKind::Jump { target } => {
                self.next_ip = Some(*target);
                Ok(true)
            }
            LlilKind::Call { target, .. } => {
                self.next_ip = *target;
                Ok(true)
            }
            LlilKind::Return | LlilKind::IndirectJump => Ok(true),
            LlilKind::OpaqueEffect(barrier) => {
                if barrier.clobbers_flags {
                    self.flags = Flags::default();
                }
                Ok(false)
            }
        }
    }
}
