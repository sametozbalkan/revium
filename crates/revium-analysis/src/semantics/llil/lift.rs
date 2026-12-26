use super::types::{
    CondCode, LlilBinOp, LlilBlock, LlilKind, LlilOp, LlilOperand, LlilReport, LlilUnaryOp,
    MemExpr, OpaqueBarrier, RegLane, SegReg, mask_to_reg_names,
};
use crate::semantics::{Span, Stop, frames};
use crate::structure::Structure;
use anyhow::{Result, ensure};
use iced_x86::{
    Code, Decoder, DecoderOptions, EncodingKind, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpKind, Register,
};
use std::collections::BTreeSet;

fn mem_expr(ins: &Instruction) -> Option<MemExpr> {
    let segment = match ins.segment_prefix() {
        Register::None => None,
        Register::FS => Some(SegReg::Fs),
        Register::GS => Some(SegReg::Gs),
        _ => return None,
    };
    if ins.memory_base() == Register::RIP {
        return Some(MemExpr {
            base: None,
            index: None,
            disp: 0,
            rip_target: Some(ins.ip_rel_memory_address()),
            segment,
        });
    }
    let base = match ins.memory_base() {
        Register::None => None,
        r if r.is_gpr64() => Some(r.number() as u8),
        _ => return None,
    };
    let index = match ins.memory_index() {
        Register::None => None,
        r if r.is_gpr64() => Some((r.number() as u8, ins.memory_index_scale() as u8)),
        _ => return None,
    };
    let disp = ins.memory_displacement64() as i64;
    Some(MemExpr {
        base,
        index,
        disp,
        rip_target: None,
        segment,
    })
}

fn imm_operand(ins: &Instruction, op_index: u32) -> Option<u64> {
    Some(match ins.op_kind(op_index) {
        OpKind::Immediate8 => ins.immediate8() as u64,
        OpKind::Immediate16 => ins.immediate16() as u64,
        OpKind::Immediate32 => ins.immediate32() as u64,
        OpKind::Immediate64 => ins.immediate64(),
        OpKind::Immediate8to16 => ins.immediate8to16() as i64 as u64,
        OpKind::Immediate8to32 => ins.immediate8to32() as i64 as u64,
        OpKind::Immediate8to64 => ins.immediate8to64() as u64,
        OpKind::Immediate32to64 => ins.immediate32to64() as u64,
        _ => return None,
    })
}

fn read_operand(ins: &Instruction, op_index: u32) -> Option<LlilOperand> {
    match ins.op_kind(op_index) {
        OpKind::Register => RegLane::from_register(ins.op_register(op_index)).map(LlilOperand::Reg),
        _ => imm_operand(ins, op_index).map(LlilOperand::Imm),
    }
}

fn mem_width_bits(ins: &Instruction) -> Option<u8> {
    match ins.memory_size().size() {
        1 => Some(8),
        2 => Some(16),
        4 => Some(32),
        8 => Some(64),
        _ => None,
    }
}

fn opaque_barrier(
    ins: &Instruction,
    source: Span,
    stop: Stop,
    factory: &mut InstructionInfoFactory,
) -> OpaqueBarrier {
    let mnemonic = format!("{:?}", ins.mnemonic()).to_ascii_lowercase();
    let fatal_control = stop == Stop::AmbiguousCode
        || stop == Stop::MissingBytes
        || ins.is_invalid()
        || matches!(
            ins.mnemonic(),
            Mnemonic::Ud0
                | Mnemonic::Ud1
                | Mnemonic::Ud2
                | Mnemonic::Hlt
                | Mnemonic::Ret
                | Mnemonic::Retf
                | Mnemonic::Iret
                | Mnemonic::Iretd
                | Mnemonic::Iretq
                | Mnemonic::Sysret
                | Mnemonic::Sysexit
                | Mnemonic::Loop
                | Mnemonic::Loope
                | Mnemonic::Loopne
                | Mnemonic::Jrcxz
                | Mnemonic::Jecxz
                | Mnemonic::Jcxz
                | Mnemonic::Xbegin
        );
    let mut mask: u16 = 0;
    let mut memory_barrier =
        fatal_control || ins.has_lock_prefix() || ins.has_rep_prefix() || ins.has_repne_prefix();

    if fatal_control
        || matches!(
            ins.mnemonic(),
            Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Int3
        )
    {
        mask = 0xffff;
        memory_barrier = true;
    } else {
        let info = factory.info(ins);
        for used in info.used_registers() {
            let reg = used.register();
            if reg.is_gpr() && frames::writes(used.access()) {
                mask |= 1u16 << (reg.full_register().number() as u8);
            }
        }
        if info
            .used_memory()
            .iter()
            .any(|m| frames::writes(m.access()))
        {
            memory_barrier = true;
        }
        if matches!(
            ins.mnemonic(),
            Mnemonic::Cpuid
                | Mnemonic::Rdtsc
                | Mnemonic::Rdtscp
                | Mnemonic::Mfence
                | Mnemonic::Sfence
                | Mnemonic::Lfence
                | Mnemonic::Wrmsr
                | Mnemonic::Out
                | Mnemonic::Outsb
                | Mnemonic::Outsw
                | Mnemonic::Outsd
                | Mnemonic::Invlpg
                | Mnemonic::Clflush
                | Mnemonic::Clflushopt
                | Mnemonic::Swapgs
                | Mnemonic::Xrstor
                | Mnemonic::Fxrstor
                | Mnemonic::Xend
                | Mnemonic::Xabort
                | Mnemonic::Iret
                | Mnemonic::Iretd
                | Mnemonic::Iretq
                | Mnemonic::Sysret
                | Mnemonic::Vmcall
                | Mnemonic::Vmmcall
        ) {
            memory_barrier = true;
        }
    }

    // Conservatively invalidate flags across every opaque barrier so stale
    // pre-barrier predicates can never cross into downstream branches or cmovs.
    let clobbers_flags = true;
    let writes_rsp = (mask & (1u16 << 4)) != 0;
    OpaqueBarrier {
        va: source.va,
        source,
        mnemonic,
        stop,
        clobbered_regs: mask_to_reg_names(mask),
        clobbered_mask: mask,
        clobbers_flags,
        memory_barrier,
        writes_rsp,
        fatal_control,
    }
}

/// Lift one decoded x86-64 instruction into an LLIL operation with exact byte
/// `Span` attribution. Unmodeled or restricted encodings become an explicit
/// `OpaqueEffect` barrier instead of failing or dropping metadata.
pub fn lift_decoded(
    ins: &Instruction,
    source: Span,
    ambiguous: bool,
    factory: &mut InstructionInfoFactory,
) -> LlilOp {
    if ambiguous {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::AmbiguousCode, factory)),
        };
    }
    if ins.is_invalid() {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::MissingBytes, factory)),
        };
    }
    if ins.has_lock_prefix()
        || ins.has_rep_prefix()
        || ins.has_repne_prefix()
        || (ins.has_segment_prefix()
            && !matches!(ins.segment_prefix(), Register::FS | Register::GS)
            && !(ins.segment_prefix() == Register::CS
                && matches!(ins.code(), Code::Nop_rm16 | Code::Nop_rm32 | Code::Nop_rm64)))
    {
        return LlilOp {
            source,
            kind: LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::Prefix, factory)),
        };
    }

    let kind = try_lift_kind(ins).unwrap_or_else(|| {
        LlilKind::OpaqueEffect(opaque_barrier(ins, source, Stop::Unsupported, factory))
    });
    LlilOp { source, kind }
}

/// Decode and lift a single instruction from raw bytes (used by tests and the
/// offline Wazabin/SLEIGH differential oracle). Rejects truncated or invalid
/// encodings explicitly.
pub fn lift_instruction(va: u64, file: u64, bytes: &[u8]) -> Result<LlilOp> {
    ensure!(!bytes.is_empty(), "empty instruction bytes");
    let ins = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE).decode();
    ensure!(
        !ins.is_invalid() && ins.len() == bytes.len(),
        "invalid or truncated x86-64 encoding"
    );
    let source = Span {
        va,
        file,
        len: bytes.len() as u8,
    };
    let mut factory = InstructionInfoFactory::new();
    Ok(lift_decoded(&ins, source, false, &mut factory))
}

/// Lift legacy scalar double memory store `movsd [base+disp], xmm` into
/// `LlilKind::FloatStore`. Rejects reg-reg, loads, `movss`, packed SSE,
/// VEX/EVEX, `lock`, segment overrides, indexed, RIP-relative, and absolute forms.
pub(crate) fn lift_movsd_mem_store(ins: &Instruction) -> Option<LlilKind> {
    if ins.code() != Code::Movsd_xmmm64_xmm
        || ins.encoding() != EncodingKind::Legacy
        || ins.has_lock_prefix()
        || ins.has_segment_prefix()
        || ins.op0_kind() != OpKind::Memory
        || ins.op1_kind() != OpKind::Register
    {
        return None;
    }
    let src = ins.op1_register();
    if !src.is_xmm() || src.number() >= 16 {
        return None;
    }
    let addr = mem_expr(ins)?;
    if addr.base.is_none()
        || addr.index.is_some()
        || addr.rip_target.is_some()
        || addr.segment.is_some()
    {
        return None;
    }
    Some(LlilKind::FloatStore {
        addr,
        src_xmm: src.number() as u8,
        width_bits: 64,
    })
}

fn try_lift_kind(ins: &Instruction) -> Option<LlilKind> {
    use Mnemonic::*;

    if let Some(kind) = lift_movsd_mem_store(ins) {
        return Some(kind);
    }

    let mnem = ins.mnemonic();
    if matches!(mnem, Nop)
        || (ins.code() == Code::Xchg_r16_AX && ins.op0_register() == Register::AX)
    {
        return Some(LlilKind::Nop);
    }
    if ins.code() == Code::Endbr64 {
        return Some(LlilKind::EntryMarker);
    }
    if ins.code() == Code::Retnq {
        return Some(LlilKind::Return);
    }
    if ins.code() == Code::Call_rel32_64 {
        return Some(LlilKind::Call {
            target: Some(ins.near_branch_target()),
            resume: ins.next_ip(),
        });
    }
    if ins.mnemonic() == Mnemonic::Call && ins.flow_control() == FlowControl::IndirectCall {
        return Some(LlilKind::Call {
            target: None,
            resume: ins.next_ip(),
        });
    }
    if ins.flow_control() == FlowControl::UnconditionalBranch {
        return Some(LlilKind::Jump {
            target: ins.near_branch_target(),
        });
    }
    if ins.flow_control() == FlowControl::IndirectBranch {
        return Some(LlilKind::IndirectJump);
    }
    if ins.flow_control() == FlowControl::ConditionalBranch {
        let cond = CondCode::from_iced(ins.condition_code())?;
        return Some(LlilKind::CondBranch {
            cond,
            taken: ins.near_branch_target(),
            fallthrough: ins.next_ip(),
        });
    }

    match mnem {
        Push => {
            let src = read_operand(ins, 0)?;
            let width_bits = match src {
                LlilOperand::Reg(r) => r.width_bits,
                LlilOperand::Imm(_) => 64,
            };
            if width_bits != 64 {
                return None;
            }
            Some(LlilKind::Push { src, width_bits })
        }
        Pop => {
            let dst = RegLane::from_register(ins.op0_register())?;
            if dst.width_bits != 64 {
                return None;
            }
            Some(LlilKind::Pop {
                dst,
                width_bits: 64,
            })
        }
        Lea => {
            if ins.op_kind(1) != OpKind::Memory {
                return None;
            }
            let dst = RegLane::from_register(ins.op0_register())?;
            let addr = mem_expr(ins)?;
            Some(LlilKind::EffectiveAddr { dst, addr })
        }
        Mov => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::Move {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: false,
            }),
            (OpKind::Register, _) => Some(LlilKind::Const {
                dst: RegLane::from_register(ins.op0_register())?,
                value: imm_operand(ins, 1)?,
            }),
            (OpKind::Memory, _) => Some(LlilKind::Store {
                addr: mem_expr(ins)?,
                src: read_operand(ins, 1)?,
                width_bits: mem_width_bits(ins)?,
            }),
            _ => None,
        },
        Movzx => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::ZeroExt {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: false,
            }),
            _ => None,
        },
        Movsx | Movsxd => match (ins.op_kind(0), ins.op_kind(1)) {
            (OpKind::Register, OpKind::Register) => Some(LlilKind::SignExt {
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            }),
            (OpKind::Register, OpKind::Memory) => Some(LlilKind::Load {
                dst: RegLane::from_register(ins.op0_register())?,
                addr: mem_expr(ins)?,
                width_bits: mem_width_bits(ins)?,
                sign_extend: true,
            }),
            _ => None,
        },
        Cmove | Cmovne | Cmovb | Cmovbe | Cmova | Cmovae | Cmovl | Cmovle | Cmovg | Cmovge
        | Cmovs | Cmovns | Cmovo | Cmovno | Cmovp | Cmovnp => {
            if ins.op_kind(0) != OpKind::Register || ins.op_kind(1) != OpKind::Register {
                return None;
            }
            let cond = CondCode::from_iced(ins.condition_code())?;
            Some(LlilKind::CondMove {
                cond,
                dst: RegLane::from_register(ins.op0_register())?,
                src: RegLane::from_register(ins.op1_register())?,
            })
        }
        Cmp | Test => {
            let is_test = mnem == Test;
            if ins.op_kind(0) == OpKind::Memory && !is_test {
                return Some(LlilKind::MemCompare {
                    addr: mem_expr(ins)?,
                    rhs: read_operand(ins, 1)?,
                    width_bits: mem_width_bits(ins)?,
                    reg_lhs: false,
                });
            }
            if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Memory && !is_test {
                let lhs_reg = RegLane::from_register(ins.op0_register())?;
                return Some(LlilKind::MemCompare {
                    addr: mem_expr(ins)?,
                    rhs: LlilOperand::Reg(lhs_reg),
                    width_bits: lhs_reg.width_bits,
                    reg_lhs: true,
                });
            }
            if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) != OpKind::Memory {
                let lhs_reg = RegLane::from_register(ins.op0_register())?;
                let rhs = read_operand(ins, 1)?;
                return Some(LlilKind::Compare {
                    is_test,
                    lhs: LlilOperand::Reg(lhs_reg),
                    rhs,
                    width_bits: lhs_reg.width_bits,
                });
            }
            None
        }
        Sete | Setne | Setb | Setbe | Seta | Setae | Setl | Setle | Setg | Setge | Sets | Setns
        | Seto | Setno | Setp | Setnp => {
            if ins.op_kind(0) != OpKind::Register {
                return None;
            }
            let cond = CondCode::from_iced(ins.condition_code())?;
            let dst = RegLane::from_register(ins.op0_register())?;
            Some(LlilKind::SetCond { cond, dst })
        }
        Bt => {
            if ins.op_kind(0) != OpKind::Register || ins.op_kind(1) == OpKind::Memory {
                return None;
            }
            let base = RegLane::from_register(ins.op0_register())?;
            let bit = read_operand(ins, 1)?;
            Some(LlilKind::BitTest {
                base: LlilOperand::Reg(base),
                bit,
                width_bits: base.width_bits,
            })
        }
        Add | Sub | And | Or | Xor | Shl | Shr | Sar | Rol | Ror => {
            let op = match mnem {
                Add => LlilBinOp::Add,
                Sub => LlilBinOp::Sub,
                And => LlilBinOp::And,
                Or => LlilBinOp::Or,
                Xor => LlilBinOp::Xor,
                Shl => LlilBinOp::Shl,
                Shr => LlilBinOp::Shr,
                Sar => LlilBinOp::Sar,
                Rol => LlilBinOp::Rol,
                Ror => LlilBinOp::Ror,
                _ => return None,
            };
            match (ins.op_kind(0), ins.op_kind(1)) {
                (OpKind::Register, OpKind::Memory) => None,
                (OpKind::Register, _) => {
                    let dst = RegLane::from_register(ins.op0_register())?;
                    let rhs = read_operand(ins, 1)?;
                    Some(LlilKind::BinOp {
                        op,
                        dst,
                        lhs: LlilOperand::Reg(dst),
                        rhs,
                        sets_flags: true,
                    })
                }
                (OpKind::Memory, _) if matches!(mnem, Add | Sub | And | Or | Xor) => {
                    Some(LlilKind::MemBinOp {
                        op,
                        addr: mem_expr(ins)?,
                        rhs: read_operand(ins, 1)?,
                        width_bits: mem_width_bits(ins)?,
                        sets_flags: true,
                    })
                }
                _ => None,
            }
        }
        Imul => {
            if ins.op_count() == 2
                && ins.op_kind(0) == OpKind::Register
                && ins.op_kind(1) == OpKind::Register
            {
                let dst = RegLane::from_register(ins.op0_register())?;
                let rhs = LlilOperand::Reg(RegLane::from_register(ins.op1_register())?);
                return Some(LlilKind::BinOp {
                    op: LlilBinOp::Imul,
                    dst,
                    lhs: LlilOperand::Reg(dst),
                    rhs,
                    sets_flags: true,
                });
            }
            if ins.op_count() == 3
                && ins.op_kind(0) == OpKind::Register
                && ins.op_kind(1) == OpKind::Register
            {
                let dst = RegLane::from_register(ins.op0_register())?;
                let lhs = LlilOperand::Reg(RegLane::from_register(ins.op1_register())?);
                let rhs = read_operand(ins, 2)?;
                return Some(LlilKind::BinOp {
                    op: LlilBinOp::Imul,
                    dst,
                    lhs,
                    rhs,
                    sets_flags: true,
                });
            }
            None
        }
        Neg | Not => {
            if ins.op_kind(0) != OpKind::Register {
                return None;
            }
            let dst = RegLane::from_register(ins.op0_register())?;
            Some(LlilKind::UnaryOp {
                op: if mnem == Neg {
                    LlilUnaryOp::Neg
                } else {
                    LlilUnaryOp::Not
                },
                dst,
                src: dst,
                sets_flags: mnem == Neg,
            })
        }
        _ => None,
    }
}

/// Lift every basic block of `graph` into layered LLIL with exact byte `Span`s
/// and non-fatal `OpaqueEffect` continuation.
pub fn lift_graph(graph: &Structure) -> Result<LlilReport> {
    let ambiguous = frames::ambiguous_sites(graph);
    let mut factory = InstructionInfoFactory::new();
    let mut report = LlilReport::default();

    for block in &graph.blocks {
        let mut lb = LlilBlock {
            start: block.start,
            ops: Vec::new(),
            total_instructions: 0,
            lifted_instructions: 0,
            opaque_instructions: 0,
            continued_after_opaque: 0,
            barriers: Vec::new(),
        };
        let mut saw_opaque = false;
        let mut seen_vas = BTreeSet::new();
        for (&va, line) in graph.lines.range(block.start..=block.last) {
            if !seen_vas.insert(va) {
                continue;
            }
            lb.total_instructions += 1;
            let source = Span {
                va: line.va,
                file: line.file,
                len: line.bytes.len() as u8,
            };
            let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
            ensure!(
                !ins.is_invalid() && ins.len() == line.bytes.len(),
                "llil source width mismatch at {va:#x}"
            );
            let op = lift_decoded(&ins, source, ambiguous.contains(&va), &mut factory);
            match &op.kind {
                LlilKind::OpaqueEffect(barrier) => {
                    lb.opaque_instructions += 1;
                    lb.barriers.push(barrier.clone());
                    let fatal = barrier.fatal_control;
                    lb.ops.push(op);
                    saw_opaque = true;
                    if fatal {
                        break;
                    }
                }
                _ => {
                    lb.lifted_instructions += 1;
                    if saw_opaque {
                        lb.continued_after_opaque += 1;
                    }
                    lb.ops.push(op);
                }
            }
        }
        report.total_instructions += lb.total_instructions;
        report.lifted_instructions += lb.lifted_instructions;
        report.opaque_instructions += lb.opaque_instructions;
        report.continued_after_opaque += lb.continued_after_opaque;
        report.barriers.extend(lb.barriers.iter().cloned());
        report.blocks.push(lb);
    }

    Ok(report)
}
