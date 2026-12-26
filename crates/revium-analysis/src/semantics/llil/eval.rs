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
                    *src_xmm < 16 && *width_bits == 64,
                    "invalid FloatStore operands: xmm{src_xmm}, width {width_bits}"
                );
                let ea = self.eval_addr(addr);
                let val = self.read_xmm_low64(*src_xmm);
                self.write_mem(ea, 64, val);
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
