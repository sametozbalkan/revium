//! Isolated Wazabin SLEIGH semantic evaluator for R4.15.6.
//! Built and run strictly outside the Revium workspace.

use serde::{Deserialize, Serialize};
use sleigh::{
    CompiledSpec, Compiler, Decoder, LabelId, Opcode, PcodeOp, PcodePlan, PcodeSink, SPACE_CONST,
    SourceDb, SpaceType, Varnode,
};
use std::{
    collections::BTreeMap,
    env, fs,
    hint::black_box,
    path::PathBuf,
    time::Instant,
};

const BASE_VA: u64 = 0x1000;
const MODE: [(&str, u8); 3] = [("longMode", 1), ("addrsize", 2), ("opsize", 1)];
const TRACKED_REGS: &[&str] = &["RAX", "RBX", "RCX", "RDX", "RDI", "RSI", "RBP", "RSP", "R9"];
const TRACKED_FLAGS: &[&str] = &["CF", "ZF", "SF", "OF"];

#[derive(Deserialize)]
struct Controls {
    cases: Vec<ControlCase>,
}

#[derive(Deserialize)]
struct ControlCase {
    id: String,
    category: String,
    bytes: String,
    expected_len: usize,
    kind: String,
    vectors: Vec<TestVector>,
}

#[derive(Deserialize)]
struct TestVector {
    label: String,
    fs_base: String,
    regs_in: BTreeMap<String, String>,
    flags_in: BTreeMap<String, u8>,
    mem_in: BTreeMap<String, String>,
    expected: ExpectedState,
}

#[derive(Deserialize)]
struct ExpectedState {
    regs: BTreeMap<String, String>,
    flags: BTreeMap<String, Option<u8>>,
    mem_reads: Vec<MemOp>,
    mem_writes: Vec<MemOp>,
    next_rip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
struct MemOp {
    addr: String,
    size: usize,
    value: String,
}

#[derive(Serialize)]
struct VectorResult {
    label: String,
    passed: bool,
    diagnostic_passed: bool,
    raw_mem_reads: usize,
    ops_executed: usize,
    callother_ops: Vec<String>,
    mismatches: Vec<String>,
    diagnostic_mismatches: Vec<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct CaseResult {
    id: String,
    category: String,
    kind: String,
    bytes: String,
    expected_len: usize,
    decoded: bool,
    decoded_len: usize,
    display: String,
    pcode_ok: bool,
    pcode_op_count: usize,
    pcode_error: Option<String>,
    callother_names: Vec<String>,
    span_valid: bool,
    case_passed: bool,
    diagnostic_case_passed: bool,
    verdict: String,
    vectors: Vec<VectorResult>,
}

#[derive(Serialize)]
struct WazabinReport {
    schema: String,
    host: String,
    spec_label: String,
    spec_path: String,
    mode: String,
    order: String,
    fingerprint: String,
    unsized_locals_count: usize,
    compile_or_load_ms: f64,
    serialized_spec_bytes: usize,
    case_count: usize,
    positive_cases_passed: usize,
    positive_cases_diagnostic_passed: usize,
    positive_cases_total: usize,
    vectors_passed: usize,
    vectors_diagnostic_passed: usize,
    vectors_total: usize,
    negative_cases_passed: usize,
    negative_cases_total: usize,
    warm_batch_iterations: usize,
    warm_pcode_ops_ns_per_inst: f64,
    warm_streamed_ns_per_inst: f64,
    cases: Vec<CaseResult>,
}

struct CountingSink {
    ops: usize,
}

impl PcodeSink for CountingSink {
    fn op(&mut self, _opcode: Opcode, _output: Option<Varnode>, _inputs: &[Varnode]) {
        self.ops += 1;
    }
    fn label(&mut self, _label: LabelId) {}
    fn branch_label(&mut self, _opcode: Opcode, _label: LabelId, _condition: Option<Varnode>) {
        self.ops += 1;
    }
}

fn parse_hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex"))
        .collect()
}

fn parse_hex_u64(s: &str) -> u64 {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16).expect("valid hex u64")
}

fn hex64(v: u64) -> String {
    format!("0x{v:016x}")
}

fn mask_u128(size_bytes: usize) -> u128 {
    let bits = size_bytes * 8;
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn sext_u128(val: u128, src_bytes: usize, dst_bytes: usize) -> u128 {
    let src_bits = src_bytes * 8;
    let masked = val & mask_u128(src_bytes);
    let extended = if src_bits < 128 && ((masked >> (src_bits - 1)) & 1) != 0 {
        masked | (!mask_u128(src_bytes))
    } else {
        masked
    };
    extended & mask_u128(dst_bytes)
}

fn signed_lt(a: u128, b: u128, size_bytes: usize) -> bool {
    let sa = sext_u128(a, size_bytes, 16) as i128;
    let sb = sext_u128(b, size_bytes, 16) as i128;
    sa < sb
}

fn signed_le(a: u128, b: u128, size_bytes: usize) -> bool {
    let sa = sext_u128(a, size_bytes, 16) as i128;
    let sb = sext_u128(b, size_bytes, 16) as i128;
    sa <= sb
}

struct Machine<'a> {
    spec: &'a CompiledSpec,
    reg_space: sleigh::SpaceId,
    unique_space: sleigh::SpaceId,
    ram_space: sleigh::SpaceId,
    pcode_op_names: Vec<String>,
    regs: BTreeMap<u64, u8>,
    unique: BTreeMap<u64, u8>,
    ram: BTreeMap<u64, u8>,
    mem_reads: Vec<MemOp>,
    mem_reads_before_write: Vec<MemOp>,
    mem_writes: Vec<MemOp>,
    callother_ops: Vec<String>,
    undef_poison: Option<u128>,
}

impl<'a> Machine<'a> {
    fn new(spec: &'a CompiledSpec, undef_poison: Option<u128>) -> Self {
        let mut reg_space = None;
        let mut unique_space = None;
        let mut ram_space = None;
        for sp in spec.spaces() {
            match sp.space().ty {
                SpaceType::Register => reg_space = Some(sp.id),
                SpaceType::Unique => unique_space = Some(sp.id),
                SpaceType::Ram if sp.id == spec.default_space() => ram_space = Some(sp.id),
                _ => {}
            }
        }
        Self {
            spec,
            reg_space: reg_space.expect("register space"),
            unique_space: unique_space.expect("unique space"),
            ram_space: ram_space.expect("ram space"),
            pcode_op_names: spec.pcode_ops().map(str::to_owned).collect(),
            regs: BTreeMap::new(),
            unique: BTreeMap::new(),
            ram: BTreeMap::new(),
            mem_reads: Vec::new(),
            mem_reads_before_write: Vec::new(),
            mem_writes: Vec::new(),
            callother_ops: Vec::new(),
            undef_poison,
        }
    }

    fn write_bytes(map: &mut BTreeMap<u64, u8>, offset: u64, size: usize, val: u128) {
        for i in 0..size {
            let b = ((val >> (i * 8)) & 0xff) as u8;
            map.insert(offset.wrapping_add(i as u64), b);
        }
    }

    fn read_bytes(map: &BTreeMap<u64, u8>, offset: u64, size: usize) -> u128 {
        let mut out = 0u128;
        for i in 0..size {
            let b = u128::from(*map.get(&offset.wrapping_add(i as u64)).unwrap_or(&0));
            out |= b << (i * 8);
        }
        out
    }

    fn set_named_reg(&mut self, name: &str, val: u64) -> Result<(), String> {
        let reg = self
            .spec
            .register(name)
            .ok_or_else(|| format!("missing register `{name}` in spec"))?;
        let vn = self
            .spec
            .register_varnode(reg.id)
            .ok_or_else(|| format!("missing varnode for `{name}`"))?;
        Self::write_bytes(&mut self.regs, vn.offset, vn.size, u128::from(val));
        Ok(())
    }

    fn get_named_reg(&self, name: &str) -> Result<u64, String> {
        let reg = self
            .spec
            .register(name)
            .ok_or_else(|| format!("missing register `{name}` in spec"))?;
        let vn = self
            .spec
            .register_varnode(reg.id)
            .ok_or_else(|| format!("missing varnode for `{name}`"))?;
        Ok(Self::read_bytes(&self.regs, vn.offset, vn.size) as u64)
    }

    fn read_vn(&self, vn: Varnode) -> Result<u128, String> {
        if vn.size == 0 || vn.size > 16 {
            return Err(format!("unsupported varnode read size {}", vn.size));
        }
        if vn.space == SPACE_CONST {
            return Ok(u128::from(vn.offset) & mask_u128(vn.size));
        }
        if vn.space == self.reg_space {
            return Ok(Self::read_bytes(&self.regs, vn.offset, vn.size));
        }
        if vn.space == self.unique_space {
            return Ok(Self::read_bytes(&self.unique, vn.offset, vn.size));
        }
        if vn.space == self.ram_space {
            return Ok(Self::read_bytes(&self.ram, vn.offset, vn.size));
        }
        Err(format!("unsupported read space {:?}", vn.space))
    }

    fn write_vn(&mut self, vn: Varnode, val: u128) -> Result<(), String> {
        if vn.size == 0 || vn.size > 16 {
            return Err(format!("unsupported varnode write size {}", vn.size));
        }
        let masked = val & mask_u128(vn.size);
        if vn.space == self.reg_space {
            Self::write_bytes(&mut self.regs, vn.offset, vn.size, masked);
            return Ok(());
        }
        if vn.space == self.unique_space {
            Self::write_bytes(&mut self.unique, vn.offset, vn.size, masked);
            return Ok(());
        }
        if vn.space == self.ram_space {
            Self::write_bytes(&mut self.ram, vn.offset, vn.size, masked);
            return Ok(());
        }
        Err(format!("unsupported write space {:?}", vn.space))
    }

    fn execute(&mut self, ops: &[PcodeOp], fallthrough_rip: u64) -> Result<(u64, usize), String> {
        let mut pc: usize = 0;
        let mut executed: usize = 0;
        let max_steps = 1024usize;
        while pc < ops.len() {
            executed += 1;
            if executed > max_steps {
                return Err("p-code step budget exceeded".into());
            }
            let op = &ops[pc];
            let mut next_pc = pc + 1;
            match op.opcode {
                Opcode::Copy => {
                    let v = self.read_vn(op.inputs[0])?;
                    self.write_vn(op.output.ok_or("COPY missing output")?, v)?;
                }
                Opcode::Load => {
                    let space_id = op.inputs[0].offset as usize;
                    let addr = self.read_vn(op.inputs[1])? as u64;
                    let out = op.output.ok_or("LOAD missing output")?;
                    if usize::from(self.ram_space) != space_id {
                        return Err(format!("LOAD from non-ram space id {space_id}"));
                    }
                    let v = Self::read_bytes(&self.ram, addr, out.size);
                    let mem_op = MemOp {
                        addr: hex64(addr),
                        size: out.size,
                        value: hex64(v as u64),
                    };
                    if self.mem_writes.is_empty() && !self.mem_reads_before_write.contains(&mem_op)
                    {
                        self.mem_reads_before_write.push(mem_op.clone());
                    }
                    self.mem_reads.push(mem_op);
                    self.write_vn(out, v)?;
                }
                Opcode::Store => {
                    let space_id = op.inputs[0].offset as usize;
                    let addr = self.read_vn(op.inputs[1])? as u64;
                    let val = self.read_vn(op.inputs[2])?;
                    let sz = op.inputs[2].size;
                    if usize::from(self.ram_space) != space_id {
                        return Err(format!("STORE to non-ram space id {space_id}"));
                    }
                    Self::write_bytes(&mut self.ram, addr, sz, val);
                    self.mem_writes.push(MemOp {
                        addr: hex64(addr),
                        size: sz,
                        value: hex64(val as u64),
                    });
                }
                Opcode::Branch => {
                    let target = op.inputs[0];
                    if target.space == SPACE_CONST {
                        let rel = target.offset as i64;
                        let dst = (pc as i64) + rel;
                        if dst < 0 || dst as usize > ops.len() {
                            return Err(format!("relative branch out of bounds: {dst}"));
                        }
                        next_pc = dst as usize;
                    } else {
                        return Ok((target.offset, executed));
                    }
                }
                Opcode::CBranch => {
                    let target = op.inputs[0];
                    let cond = self.read_vn(op.inputs[1])?;
                    if cond != 0 {
                        if target.space == SPACE_CONST {
                            let rel = target.offset as i64;
                            let dst = (pc as i64) + rel;
                            if dst < 0 || dst as usize > ops.len() {
                                return Err(format!("relative cbranch out of bounds: {dst}"));
                            }
                            next_pc = dst as usize;
                        } else {
                            return Ok((target.offset, executed));
                        }
                    }
                }
                Opcode::BranchInd | Opcode::Return => {
                    let dst = self.read_vn(op.inputs[0])? as u64;
                    return Ok((dst, executed));
                }
                Opcode::Call => {
                    let target = op.inputs[0];
                    return Ok((target.offset, executed));
                }
                Opcode::CallInd => {
                    let dst = self.read_vn(op.inputs[0])? as u64;
                    return Ok((dst, executed));
                }
                Opcode::CallOther => {
                    let idx = op.inputs[0].offset as usize;
                    let name = self
                        .pcode_op_names
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| format!("unknown_userop_{idx}"));
                    self.callother_ops.push(name.clone());
                    if name == "undef" {
                        if let Some(poison) = self.undef_poison {
                            if let Some(out) = op.output {
                                self.write_vn(out, poison)?;
                            }
                            pc = next_pc;
                            continue;
                        }
                    }
                    return Err(format!("CALLOTHER:{name}"));
                }
                Opcode::IntZext => {
                    let v = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("INT_ZEXT missing output")?;
                    self.write_vn(out, v & mask_u128(op.inputs[0].size))?;
                }
                Opcode::IntSext => {
                    let v = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("INT_SEXT missing output")?;
                    let res = sext_u128(v, op.inputs[0].size, out.size);
                    self.write_vn(out, res)?;
                }
                Opcode::SubPiece => {
                    let v = self.read_vn(op.inputs[0])?;
                    let byte_shift = op.inputs[1].offset as usize;
                    let out = op.output.ok_or("SUBPIECE missing output")?;
                    let res = if byte_shift * 8 >= 128 {
                        0
                    } else {
                        (v >> (byte_shift * 8)) & mask_u128(out.size)
                    };
                    self.write_vn(out, res)?;
                }
                Opcode::Piece => {
                    let hi = self.read_vn(op.inputs[0])?;
                    let lo = self.read_vn(op.inputs[1])?;
                    let lo_bits = op.inputs[1].size * 8;
                    let out = op.output.ok_or("PIECE missing output")?;
                    let res = ((hi << lo_bits) | (lo & mask_u128(op.inputs[1].size)))
                        & mask_u128(out.size);
                    self.write_vn(out, res)?;
                }
                Opcode::IntAdd => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_ADD missing output")?;
                    self.write_vn(out, a.wrapping_add(b))?;
                }
                Opcode::IntSub => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_SUB missing output")?;
                    self.write_vn(out, a.wrapping_sub(b))?;
                }
                Opcode::IntCarry => {
                    let sz = op.inputs[0].size;
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_CARRY missing output")?;
                    let carry = if sz < 16 {
                        (a + b) > mask_u128(sz)
                    } else {
                        a.checked_add(b).is_none()
                    };
                    self.write_vn(out, u128::from(carry))?;
                }
                Opcode::IntSCarry => {
                    let sz = op.inputs[0].size;
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let res = a.wrapping_add(b) & mask_u128(sz);
                    let sign = 1u128 << (sz * 8 - 1);
                    let ovf = ((!(a ^ b)) & (a ^ res) & sign) != 0;
                    let out = op.output.ok_or("INT_SCARRY missing output")?;
                    self.write_vn(out, u128::from(ovf))?;
                }
                Opcode::IntSBorrow => {
                    let sz = op.inputs[0].size;
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let res = a.wrapping_sub(b) & mask_u128(sz);
                    let sign = 1u128 << (sz * 8 - 1);
                    let ovf = (((a ^ b) & (a ^ res)) & sign) != 0;
                    let out = op.output.ok_or("INT_SBORROW missing output")?;
                    self.write_vn(out, u128::from(ovf))?;
                }
                Opcode::Int2Comp => {
                    let a = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("INT_2COMP missing output")?;
                    self.write_vn(out, (!a).wrapping_add(1))?;
                }
                Opcode::IntNegate => {
                    let a = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("INT_NEGATE missing output")?;
                    self.write_vn(out, !a)?;
                }
                Opcode::IntXor => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_XOR missing output")?;
                    self.write_vn(out, a ^ b)?;
                }
                Opcode::IntAnd => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_AND missing output")?;
                    self.write_vn(out, a & b)?;
                }
                Opcode::IntOr => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_OR missing output")?;
                    self.write_vn(out, a | b)?;
                }
                Opcode::IntLeft => {
                    let a = self.read_vn(op.inputs[0])?;
                    let sh = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_LEFT missing output")?;
                    let bits = (out.size * 8) as u128;
                    let res = if sh >= bits { 0 } else { a << (sh as u32) };
                    self.write_vn(out, res)?;
                }
                Opcode::IntRight => {
                    let a = self.read_vn(op.inputs[0])?;
                    let sh = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_RIGHT missing output")?;
                    let bits = (op.inputs[0].size * 8) as u128;
                    let res = if sh >= bits { 0 } else { a >> (sh as u32) };
                    self.write_vn(out, res)?;
                }
                Opcode::IntSRight => {
                    let sz = op.inputs[0].size;
                    let a = sext_u128(self.read_vn(op.inputs[0])?, sz, 16) as i128;
                    let sh = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_SRIGHT missing output")?;
                    let bits = (sz * 8) as u128;
                    let res = if sh >= bits {
                        if a < 0 { u128::MAX } else { 0 }
                    } else {
                        (a >> (sh as u32)) as u128
                    };
                    self.write_vn(out, res)?;
                }
                Opcode::IntMult => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_MULT missing output")?;
                    self.write_vn(out, a.wrapping_mul(b))?;
                }
                Opcode::IntEqual => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_EQUAL missing output")?;
                    self.write_vn(out, u128::from(a == b))?;
                }
                Opcode::IntNotEqual => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_NOTEQUAL missing output")?;
                    self.write_vn(out, u128::from(a != b))?;
                }
                Opcode::IntLess => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_LESS missing output")?;
                    self.write_vn(out, u128::from(a < b))?;
                }
                Opcode::IntLessEqual => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_LESSEQUAL missing output")?;
                    self.write_vn(out, u128::from(a <= b))?;
                }
                Opcode::IntSLess => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_SLESS missing output")?;
                    self.write_vn(out, u128::from(signed_lt(a, b, op.inputs[0].size)))?;
                }
                Opcode::IntSLessEqual => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("INT_SLESSEQUAL missing output")?;
                    self.write_vn(out, u128::from(signed_le(a, b, op.inputs[0].size)))?;
                }
                Opcode::BoolNegate => {
                    let a = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("BOOL_NEGATE missing output")?;
                    self.write_vn(out, u128::from(a == 0))?;
                }
                Opcode::BoolAnd => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("BOOL_AND missing output")?;
                    self.write_vn(out, u128::from(a != 0 && b != 0))?;
                }
                Opcode::BoolOr => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("BOOL_OR missing output")?;
                    self.write_vn(out, u128::from(a != 0 || b != 0))?;
                }
                Opcode::BoolXor => {
                    let a = self.read_vn(op.inputs[0])?;
                    let b = self.read_vn(op.inputs[1])?;
                    let out = op.output.ok_or("BOOL_XOR missing output")?;
                    self.write_vn(out, u128::from((a != 0) ^ (b != 0)))?;
                }
                Opcode::PopCount => {
                    let a = self.read_vn(op.inputs[0])?;
                    let out = op.output.ok_or("POPCOUNT missing output")?;
                    self.write_vn(out, u128::from(a.count_ones()))?;
                }
                Opcode::LzCount => {
                    let sz = op.inputs[0].size;
                    let a = self.read_vn(op.inputs[0])?;
                    let bits = (sz * 8) as u32;
                    let lz = if a == 0 {
                        bits
                    } else {
                        a.leading_zeros() - (128 - bits)
                    };
                    let out = op.output.ok_or("LZCOUNT missing output")?;
                    self.write_vn(out, u128::from(lz))?;
                }
                other => return Err(format!("unhandled p-code opcode: {other:?}")),
            }
            pc = next_pc;
        }
        Ok((fallthrough_rip, executed))
    }
}

fn run_single(
    spec: &CompiledSpec,
    ops: &[PcodeOp],
    fallthrough_rip: u64,
    vec: &TestVector,
    undef_poison: Option<u128>,
    coalesce_mem_reads: bool,
) -> Result<(usize, usize, Vec<String>, Vec<String>), (Option<Vec<String>>, String)> {
    let mut m = Machine::new(spec, undef_poison);
    m.set_named_reg("FS_OFFSET", parse_hex_u64(&vec.fs_base))
        .map_err(|e| (None, e))?;
    for (name, hex_val) in &vec.regs_in {
        m.set_named_reg(name, parse_hex_u64(hex_val))
            .map_err(|e| (None, e))?;
    }
    for (flag, &bit) in &vec.flags_in {
        m.set_named_reg(flag, u64::from(bit))
            .map_err(|e| (None, e))?;
    }
    for (addr_hex, bytes_hex) in &vec.mem_in {
        let addr = parse_hex_u64(addr_hex);
        let raw = parse_hex_bytes(bytes_hex);
        for (i, b) in raw.into_iter().enumerate() {
            m.ram.insert(addr.wrapping_add(i as u64), b);
        }
    }

    let (actual_rip, executed) = m
        .execute(ops, fallthrough_rip)
        .map_err(|e| (Some(m.callother_ops.clone()), e))?;

    let mut mismatches = Vec::new();
    for &reg in TRACKED_REGS {
        let exp = parse_hex_u64(&vec.expected.regs[reg]);
        match m.get_named_reg(reg) {
            Ok(got) if got != exp => {
                mismatches.push(format!("reg {reg}: expected {} got {}", hex64(exp), hex64(got)));
            }
            Err(e) => mismatches.push(e),
            _ => {}
        }
    }
    for &flag in TRACKED_FLAGS {
        if let Some(exp) = vec.expected.flags[flag] {
            match m.get_named_reg(flag) {
                Ok(got) if (got & 1) as u8 != exp => {
                    mismatches.push(format!("flag {flag}: expected {exp} got {got}"));
                }
                Err(e) => mismatches.push(e),
                _ => {}
            }
        }
    }
    let exp_rip = parse_hex_u64(&vec.expected.next_rip);
    if actual_rip != exp_rip {
        mismatches.push(format!(
            "next_rip: expected {} got {}",
            hex64(exp_rip),
            hex64(actual_rip)
        ));
    }
    let observed_reads = if coalesce_mem_reads {
        &m.mem_reads_before_write
    } else {
        &m.mem_reads
    };
    if observed_reads != &vec.expected.mem_reads {
        mismatches.push(format!(
            "mem_reads: expected {:?} got {:?}",
            vec.expected.mem_reads, observed_reads
        ));
    }
    if m.mem_writes != vec.expected.mem_writes {
        mismatches.push(format!(
            "mem_writes: expected {:?} got {:?}",
            vec.expected.mem_writes, m.mem_writes
        ));
    }
    Ok((executed, m.mem_reads.len(), m.callother_ops, mismatches))
}

fn evaluate_vector(
    spec: &CompiledSpec,
    ops: &[PcodeOp],
    fallthrough_rip: u64,
    vec: &TestVector,
) -> VectorResult {
    // 1. Strict raw p-code run (zero special-casing).
    let strict = run_single(spec, ops, fallthrough_rip, vec, None, false);

    // 2. Diagnostic dual-poison run: undef() -> 0 AND undef() -> !0 must BOTH match,
    //    with pre-write deduplicated memory reads checked against architectural reads.
    let mut diag_mismatches = Vec::new();
    let mut diag_raw_reads = 0usize;
    let mut diag_ok = true;
    for (tag, poison) in [("undef=0", 0u128), ("undef=all1", u128::MAX)] {
        match run_single(spec, ops, fallthrough_rip, vec, Some(poison), true) {
            Ok((_, raw_reads, _, mm)) => {
                diag_raw_reads = raw_reads;
                if !mm.is_empty() {
                    diag_ok = false;
                    for m in mm {
                        diag_mismatches.push(format!("[{tag}] {m}"));
                    }
                }
            }
            Err((_, err)) => {
                diag_ok = false;
                diag_mismatches.push(format!("[{tag}] err: {err}"));
            }
        }
    }

    match strict {
        Ok((executed, raw_reads, callothers, mismatches)) => VectorResult {
            label: vec.label.clone(),
            passed: mismatches.is_empty(),
            diagnostic_passed: diag_ok,
            raw_mem_reads: raw_reads,
            ops_executed: executed,
            callother_ops: callothers,
            mismatches,
            diagnostic_mismatches: diag_mismatches,
            error: None,
        },
        Err((callothers, err)) => VectorResult {
            label: vec.label.clone(),
            passed: false,
            diagnostic_passed: diag_ok,
            raw_mem_reads: diag_raw_reads,
            ops_executed: 0,
            callother_ops: callothers.unwrap_or_default(),
            mismatches: Vec::new(),
            diagnostic_mismatches: diag_mismatches,
            error: Some(err),
        },
    }
}

fn collect_callother_names(spec: &CompiledSpec, ops: &[PcodeOp]) -> Vec<String> {
    let names: Vec<&str> = spec.pcode_ops().collect();
    let mut out = Vec::new();
    for op in ops {
        if op.opcode == Opcode::CallOther {
            let idx = op.inputs[0].offset as usize;
            out.push(
                names
                    .get(idx)
                    .copied()
                    .unwrap_or("unknown_userop")
                    .to_owned(),
            );
        }
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut controls_path: Option<PathBuf> = None;
    let mut spec_label = String::from("open_sleigh");
    let mut spec_path: Option<PathBuf> = None;
    let mut mode = String::from("cold");
    let mut warm_bin: Option<PathBuf> = None;
    let mut save_bin: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut reverse = false;
    let mut bench_only = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--controls" => {
                controls_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--spec-label" => {
                spec_label = args[i + 1].clone();
                i += 2;
            }
            "--spec-path" => {
                spec_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--warm-bin" => {
                mode = "warm".into();
                warm_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--save-bin" => {
                save_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--reverse" => {
                reverse = true;
                i += 1;
            }
            "--bench-only" => {
                bench_only = true;
                i += 1;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let controls_path = controls_path.expect("--controls required");
    let spec_path = spec_path.expect("--spec-path required");
    let controls: Controls =
        serde_json::from_str(&fs::read_to_string(&controls_path).expect("read controls"))
            .expect("parse controls");

    let (spec, compile_or_load_ms, serialized_spec_bytes) = if let Some(bin_path) = &warm_bin {
        let raw = fs::read(bin_path).expect("read compiled spec bin");
        let len = raw.len();
        let t0 = Instant::now();
        let (spec, _): (CompiledSpec, usize) =
            bincode::serde::decode_from_slice(&raw, bincode::config::standard())
                .expect("deserialize CompiledSpec");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        (spec, ms, len)
    } else {
        let t0 = Instant::now();
        let mut db = SourceDb::new();
        let root = db
            .add_file_from_path(&spec_path)
            .expect("read .slaspec");
        let spec = Compiler::new(&mut db)
            .compile(root)
            .expect("compile .slaspec");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        let encoded =
            bincode::serde::encode_to_vec(&spec, bincode::config::standard()).expect("encode spec");
        let len = encoded.len();
        if let Some(save_path) = &save_bin {
            fs::write(save_path, &encoded).expect("write compiled spec bin");
        }
        (spec, ms, len)
    };

    let unsized_locals_count = spec.unsized_locals().count();
    let fingerprint = spec.fingerprint().to_string();

    let decoder = Decoder::new(&spec);
    let mut context = spec.new_context();
    for (name, value) in MODE {
        let id = spec.field(name).expect("context field").id;
        spec.set_context_field(&mut context, id, value.into())
            .expect("set context");
    }

    // Warm decode+lift benchmark over all 32 positive cases.
    let positive_inputs: Vec<Vec<u8>> = controls
        .cases
        .iter()
        .filter(|c| c.kind == "semantic")
        .map(|c| parse_hex_bytes(&c.bytes))
        .collect();
    let warm_iters = 500usize;
    let total_bench_insts = warm_iters * positive_inputs.len();

    let t_ops = Instant::now();
    let mut ops_acc = 0usize;
    for _ in 0..warm_iters {
        for raw in &positive_inputs {
            let inst = decoder
                .decode_one(BASE_VA, raw, &context)
                .expect("bench decode");
            let pcode = inst.pcode_ops().expect("bench pcode_ops");
            ops_acc += pcode.ops.len();
        }
    }
    black_box(ops_acc);
    let warm_ops_ns = t_ops.elapsed().as_nanos() as f64 / total_bench_insts as f64;

    let t_stream = Instant::now();
    let mut stream_acc = 0usize;
    for _ in 0..warm_iters {
        for raw in &positive_inputs {
            let inst = decoder
                .decode_one(BASE_VA, raw, &context)
                .expect("bench decode");
            let sink = inst
                .pcode_ops_streamed(|_plan: &PcodePlan| CountingSink { ops: 0 })
                .expect("bench streamed");
            stream_acc += sink.ops;
        }
    }
    black_box(stream_acc);
    let warm_stream_ns = t_stream.elapsed().as_nanos() as f64 / total_bench_insts as f64;

    if bench_only {
        println!(
            "wazabin bench [{spec_label}/{mode}]: load_ms={compile_or_load_ms:.2} spec_bytes={serialized_spec_bytes} ops_ns={warm_ops_ns:.1} stream_ns={warm_stream_ns:.1} unsized_locals={unsized_locals_count}"
        );
        return;
    }

    let mut ordered_cases: Vec<&ControlCase> = controls.cases.iter().collect();
    if reverse {
        ordered_cases.reverse();
    }

    let mut case_results = Vec::with_capacity(ordered_cases.len());
    for c in ordered_cases {
        let raw = parse_hex_bytes(&c.bytes);
        match decoder.decode_one(BASE_VA, &raw, &context) {
            Err(err) => {
                let is_reject = c.kind == "reject_truncated" || c.kind == "reject_illegal";
                case_results.push(CaseResult {
                    id: c.id.clone(),
                    category: c.category.clone(),
                    kind: c.kind.clone(),
                    bytes: c.bytes.clone(),
                    expected_len: c.expected_len,
                    decoded: false,
                    decoded_len: 0,
                    display: format!("rejected: {err:?}"),
                    pcode_ok: false,
                    pcode_op_count: 0,
                    pcode_error: None,
                    callother_names: Vec::new(),
                    span_valid: is_reject,
                    case_passed: is_reject,
                    diagnostic_case_passed: is_reject,
                    verdict: if is_reject {
                        "pass_rejected".into()
                    } else {
                        "fail_unexpected_decode_error".into()
                    },
                    vectors: Vec::new(),
                });
            }
            Ok(inst) => {
                let dlen = inst.len();
                let display = inst.display().unwrap_or_else(|e| format!("DISPLAY_ERR:{e:?}"));
                let span_valid = dlen <= raw.len()
                    && dlen == c.expected_len
                    && inst.address() == BASE_VA
                    && inst.bytes() == &raw[..dlen]
                    && inst.next_address() == BASE_VA + dlen as u64;

                match inst.pcode_ops() {
                    Err(perr) => {
                        let accepted_reject = c.kind == "reject_illegal";
                        case_results.push(CaseResult {
                            id: c.id.clone(),
                            category: c.category.clone(),
                            kind: c.kind.clone(),
                            bytes: c.bytes.clone(),
                            expected_len: c.expected_len,
                            decoded: true,
                            decoded_len: dlen,
                            display,
                            pcode_ok: false,
                            pcode_op_count: 0,
                            pcode_error: Some(perr.to_string()),
                            callother_names: Vec::new(),
                            span_valid,
                            case_passed: false,
                            diagnostic_case_passed: false,
                            verdict: if accepted_reject {
                                "fail_decoded_illegal_then_pcode_err".into()
                            } else {
                                "fail_pcode_emit_error".into()
                            },
                            vectors: Vec::new(),
                        });
                    }
                    Ok(pcode) => {
                        let callothers = collect_callother_names(&spec, &pcode.ops);
                        if c.kind == "semantic" {
                            let vec_results: Vec<VectorResult> = c
                                .vectors
                                .iter()
                                .map(|v| {
                                    evaluate_vector(&spec, &pcode.ops, inst.next_address(), v)
                                })
                                .collect();
                            let all_vec_ok = vec_results.iter().all(|v| v.passed);
                            let all_diag_ok = vec_results.iter().all(|v| v.diagnostic_passed);
                            let case_ok = span_valid && all_vec_ok;
                            let diag_case_ok = span_valid && all_diag_ok;
                            case_results.push(CaseResult {
                                id: c.id.clone(),
                                category: c.category.clone(),
                                kind: c.kind.clone(),
                                bytes: c.bytes.clone(),
                                expected_len: c.expected_len,
                                decoded: true,
                                decoded_len: dlen,
                                display,
                                pcode_ok: true,
                                pcode_op_count: pcode.ops.len(),
                                pcode_error: None,
                                callother_names: callothers,
                                span_valid,
                                case_passed: case_ok,
                                diagnostic_case_passed: diag_case_ok,
                                verdict: if case_ok {
                                    "pass".into()
                                } else if !span_valid {
                                    "fail_span_mismatch".into()
                                } else {
                                    "fail_semantic_mismatch".into()
                                },
                                vectors: vec_results,
                            });
                        } else if c.kind == "opaque_trap" || c.kind == "opaque_system" {
                            // Valid encoding, must emit non-empty CALLOTHER (never silent NOP!).
                            let opaque_ok = span_valid && !callothers.is_empty();
                            case_results.push(CaseResult {
                                id: c.id.clone(),
                                category: c.category.clone(),
                                kind: c.kind.clone(),
                                bytes: c.bytes.clone(),
                                expected_len: c.expected_len,
                                decoded: true,
                                decoded_len: dlen,
                                display,
                                pcode_ok: true,
                                pcode_op_count: pcode.ops.len(),
                                pcode_error: None,
                                callother_names: callothers,
                                span_valid,
                                case_passed: opaque_ok,
                                diagnostic_case_passed: opaque_ok,
                                verdict: if opaque_ok {
                                    "pass_opaque_callother".into()
                                } else {
                                    "fail_missing_callother_marker".into()
                                },
                                vectors: Vec::new(),
                            });
                        } else {
                            // reject_truncated or reject_illegal decoded and emitted p-code!
                            case_results.push(CaseResult {
                                id: c.id.clone(),
                                category: c.category.clone(),
                                kind: c.kind.clone(),
                                bytes: c.bytes.clone(),
                                expected_len: c.expected_len,
                                decoded: true,
                                decoded_len: dlen,
                                display,
                                pcode_ok: true,
                                pcode_op_count: pcode.ops.len(),
                                pcode_error: None,
                                callother_names: callothers,
                                span_valid: false,
                                case_passed: false,
                                diagnostic_case_passed: false,
                                verdict: "fail_accepted_illegal_or_truncated".into(),
                                vectors: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    if reverse {
        case_results.reverse();
    }

    let positive_cases_total = case_results.iter().filter(|r| r.kind == "semantic").count();
    let positive_cases_passed = case_results
        .iter()
        .filter(|r| r.kind == "semantic" && r.case_passed)
        .count();
    let positive_cases_diagnostic_passed = case_results
        .iter()
        .filter(|r| r.kind == "semantic" && r.diagnostic_case_passed)
        .count();
    let vectors_total: usize = case_results.iter().map(|r| r.vectors.len()).sum();
    let vectors_passed: usize = case_results
        .iter()
        .flat_map(|r| &r.vectors)
        .filter(|v| v.passed)
        .count();
    let vectors_diagnostic_passed: usize = case_results
        .iter()
        .flat_map(|r| &r.vectors)
        .filter(|v| v.diagnostic_passed)
        .count();
    let negative_cases_total = case_results.iter().filter(|r| r.kind != "semantic").count();
    let negative_cases_passed = case_results
        .iter()
        .filter(|r| r.kind != "semantic" && r.case_passed)
        .count();

    let report = WazabinReport {
        schema: "revium-r4156-wazabin-v1".into(),
        host: format!("{}-{}", env::consts::OS, env::consts::ARCH),
        spec_label: spec_label.clone(),
        spec_path: spec_path.display().to_string(),
        mode: mode.clone(),
        order: if reverse { "reverse" } else { "forward" }.into(),
        fingerprint,
        unsized_locals_count,
        compile_or_load_ms,
        serialized_spec_bytes,
        case_count: case_results.len(),
        positive_cases_passed,
        positive_cases_diagnostic_passed,
        positive_cases_total,
        vectors_passed,
        vectors_diagnostic_passed,
        vectors_total,
        negative_cases_passed,
        negative_cases_total,
        warm_batch_iterations: warm_iters,
        warm_pcode_ops_ns_per_inst: warm_ops_ns,
        warm_streamed_ns_per_inst: warm_stream_ns,
        cases: case_results,
    };

    let json = serde_json::to_string_pretty(&report).expect("serialize report") + "\n";
    if let Some(path) = out_path {
        fs::write(&path, &json).expect("write report");
    } else {
        print!("{json}");
    }
    eprintln!(
        "Wazabin [{spec_label}/{mode}/{}]: strict={positive_cases_passed}/{positive_cases_total} ({vectors_passed}/{vectors_total}) diag={positive_cases_diagnostic_passed}/{positive_cases_total} ({vectors_diagnostic_passed}/{vectors_total}) neg={negative_cases_passed}/{negative_cases_total} load={compile_or_load_ms:.1}ms spec={serialized_spec_bytes}B ops={warm_ops_ns:.1}ns stream={warm_stream_ns:.1}ns",
        if reverse { "reverse" } else { "forward" }
    );
}
