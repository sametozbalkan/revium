//! Caller-only ABI frame and stack-escape analyzer for `abi_calls.rs`.
//!
//! Tracks `rsp` deltas and established `rbp` frame pointers across caller-only
//! CFG paths, pairs callee-saved `push`/`pop`/`leave` saves, recognizes
//! `sub/add rsp, imm` allocations and outgoing stack arguments (`push r64` /
//! `push imm`), normalizes `[rsp+disp]` and `[rbp+disp]` to entry-relative
//! offsets, and strictly detects escaping/indexed stack pointers (`lea reg,
//! [rsp/rbp+off]`, `mov reg, rsp`, indexed `[rsp/rbp+idx*s+disp]`).
use super::super::FrameOp;
use crate::structure::{Kind, Structure};
use iced_x86::{
    Code, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register,
};
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StackAction {
    /// Callee-saved register save/restore or `sub/add rsp, imm` frame adjustment.
    Frame {
        action: FrameOp,
        before: i64,
        after: i64,
    },
    /// Outgoing stack argument pushed before a call (`push r64` / `push imm`).
    PushArg { before: i64, after: i64 },
    /// Cleanup pop of a scratch/outgoing stack argument (e.g. `pop rdx; pop rcx`).
    PopCleanup {
        reg: Register,
        before: i64,
        after: i64,
    },
}

#[derive(Debug, Default)]
pub(super) struct AbiFramePlan {
    pub actions: Map<u64, StackAction>,
    /// Entry-relative RSP offset (`sp_delta + disp`) for `[rsp + disp]` memory operands.
    pub normalized_slots: Map<u64, i32>,
    /// Instruction VAs where `rbp` holds an active established frame pointer (`st.bp.is_some()`).
    pub bp_active_vas: Set<u64>,
    /// True if ANY caller instruction computes/leaks a stack address (`lea [rsp+..]`, `mov reg, rsp`).
    pub stack_escaped: bool,
    /// True if every exit path returns with `sp_delta == 0` and balanced saves.
    pub balanced: bool,
    /// Diagnostic reason when `balanced` is false.
    pub stop_reason: Option<String>,
    /// Exact instruction/block VA where frame balancing failed.
    pub stop_site: Option<u64>,
}

impl AbiFramePlan {
    fn fail(&mut self, site: u64, reason: impl Into<String>) {
        self.balanced = false;
        self.stop_site = Some(site);
        self.stop_reason = Some(reason.into());
    }
}

fn is_callee_saved(r: Register, pe: bool) -> bool {
    use Register::*;
    matches!(r, RBX | RBP | R12 | R13 | R14 | R15) || (pe && matches!(r, RSI | RDI))
}

#[derive(Clone, Default, PartialEq, Eq)]
struct FrameState {
    sp: i64,
    bp: Option<i64>,
    saves: Vec<(i64, Register, Option<i64>)>,
}

fn writes_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

impl AbiFramePlan {
    pub(super) fn analyze(
        graph: &Structure,
        caller_blocks: &Set<u64>,
        tail_vas: &Set<u64>,
        noreturn_vas: &Set<u64>,
        trap_vas: &Set<u64>,
        pe: bool,
    ) -> Self {
        let blocks: Map<u64, &crate::structure::Block> =
            graph.blocks.iter().map(|b| (b.start, b)).collect();
        let mut entry_states: Map<u64, FrameState> = Map::new();
        entry_states.insert(graph.root, FrameState::default());
        let mut queue = VecDeque::from([graph.root]);
        let mut factory = InstructionInfoFactory::new();

        let mut plan = AbiFramePlan {
            balanced: true,
            ..Default::default()
        };

        while let Some(bstart) = queue.pop_front() {
            let Some(block) = blocks.get(&bstart) else {
                plan.fail(bstart, "unbalanced caller frame: missing caller block");
                return plan;
            };
            let mut st = entry_states[&bstart].clone();

            for (&va, line) in graph.lines.range(block.start..=block.last) {
                let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                if ins.is_invalid() {
                    plan.fail(va, "unbalanced caller frame: invalid instruction");
                    return plan;
                }

                let bp_active = st.bp.is_some();
                if bp_active {
                    plan.bp_active_vas.insert(va);
                }
                let plain = !ins.has_lock_prefix()
                    && !ins.has_segment_prefix()
                    && !ins.has_rep_prefix()
                    && !ins.has_repne_prefix();
                // M3: Check ALL used registers (including sub-registers like `ebp`, `esp`,
                // `bp`, `sp`, ALU operands, `cmov*`, `xchg`, `push rbp` while active, etc.)
                // for any stack-pointer or active frame-pointer escape.
                let is_fp_setup = plain
                    && matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == Register::RBP
                    && ins.op1_register() == Register::RSP;
                let is_fp_teardown = plain
                    && matches!(ins.code(), Code::Mov_rm64_r64 | Code::Mov_r64_rm64)
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == Register::RSP
                    && ins.op1_register() == Register::RBP;
                let is_allowed_rsp_op = plain
                    && (matches!(
                        ins.code(),
                        Code::Push_r64
                            | Code::Pushq_imm8
                            | Code::Pushq_imm32
                            | Code::Pop_r64
                            | Code::Call_rel32_64
                            | Code::Call_rm64
                            | Code::Retnq
                            | Code::Leaveq
                            | Code::Sub_rm64_imm8
                            | Code::Sub_rm64_imm32
                            | Code::Add_rm64_imm8
                            | Code::Add_rm64_imm32
                    ) && !(ins.code() == Code::Push_r64
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == Register::RSP))
                    || is_fp_setup
                    || is_fp_teardown;
                let info_escape = factory.info(&ins);
                let is_plain_mem_base = |r: Register| {
                    plain
                        && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                        && ins.memory_base() == r
                        && ins.memory_index() == Register::None
                        && !(ins.op0_kind() == OpKind::Register
                            && ins.op0_register().full_register() == r)
                        && !(ins.op1_kind() == OpKind::Register
                            && ins.op1_register().full_register() == r)
                };
                let reads_access = |access: OpAccess| {
                    matches!(
                        access,
                        OpAccess::Read
                            | OpAccess::CondRead
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
                };
                let reads_rsp_register = info_escape.used_registers().iter().any(|u| {
                    u.register().full_register() == Register::RSP && reads_access(u.access())
                });
                let reads_active_bp_register = bp_active
                    && info_escape.used_registers().iter().any(|u| {
                        u.register().full_register() == Register::RBP && reads_access(u.access())
                    });
                let leaks_rsp =
                    (reads_rsp_register && !is_allowed_rsp_op && !is_plain_mem_base(Register::RSP))
                        || (reads_active_bp_register
                            && !is_fp_teardown
                            && !(plain && ins.code() == Code::Leaveq)
                            && !is_plain_mem_base(Register::RBP))
                        || (matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                            && (ins.memory_base() == Register::RSP
                                || ins.memory_index() == Register::RSP
                                || (bp_active
                                    && (ins.memory_base() == Register::RBP
                                        || ins.memory_index() == Register::RBP))))
                        || (ins.memory_index() != Register::None
                            && (ins.memory_base() == Register::RSP
                                || (bp_active && ins.memory_base() == Register::RBP)))
                        || (matches!(ins.code(), Code::Push_r64)
                            && ins.op0_kind() == OpKind::Register
                            && (ins.op0_register() == Register::RSP
                                || (bp_active && ins.op0_register() == Register::RBP)));
                if leaks_rsp {
                    plan.stack_escaped = true;
                }

                let before = st.sp;

                // Normalize `[rsp + disp]` and established `[rbp + disp]` memory operands
                // to entry-relative offsets. SysV AMD64 allows a 128-byte red zone below
                // `rsp`; Win64 has NO red zone (`entry_off >= st.sp`).
                if plain
                    && ins.memory_index() == Register::None
                    && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                {
                    let base_sp = match ins.memory_base() {
                        Register::RSP => Some(st.sp),
                        Register::RBP => st.bp,
                        _ => None,
                    };
                    if let Some(base_val) = base_sp {
                        let disp = ins.memory_displacement64() as i64;
                        let valid_disp = if pe {
                            base_val.checked_add(disp).is_some_and(|e| e >= st.sp)
                        } else {
                            base_val.checked_add(disp).is_some_and(|e| e >= st.sp - 128)
                        };
                        let size = ins.memory_size().size() as i64;
                        if valid_disp
                            && let Some(entry_off) = base_val.checked_add(disp)
                            && let Some(entry_end) = entry_off.checked_add(size.max(1))
                            && entry_end <= 0
                            && !st
                                .saves
                                .iter()
                                .any(|&(s, _, _)| s < entry_end && entry_off < s + 8)
                            && let Ok(off32) = i32::try_from(entry_off)
                            && (-128..=-1).contains(&off32)
                        {
                            plan.normalized_slots.insert(va, off32);
                        }
                    }
                }

                match ins.code() {
                    Code::Push_r64 if plain && ins.op0_register() != Register::RSP => {
                        let r = ins.op0_register();
                        st.sp -= 8;
                        if is_callee_saved(r, pe) && st.saves.len() < 16 {
                            st.saves.push((st.sp, r, st.bp));
                            plan.actions.insert(
                                va,
                                StackAction::Frame {
                                    action: FrameOp::Save(r.number() as u8),
                                    before,
                                    after: st.sp,
                                },
                            );
                        } else {
                            plan.actions.insert(
                                va,
                                StackAction::PushArg {
                                    before,
                                    after: st.sp,
                                },
                            );
                        }
                    }
                    Code::Pushq_imm8 | Code::Pushq_imm32 if plain => {
                        st.sp -= 8;
                        plan.actions.insert(
                            va,
                            StackAction::PushArg {
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    Code::Pop_r64 if plain && ins.op0_register() != Register::RSP => {
                        let r = ins.op0_register();
                        if let Some(&(slot, saved_r, saved_bp)) = st.saves.last()
                            && slot == st.sp
                            && saved_r == r
                        {
                            st.saves.pop();
                            if r == Register::RBP {
                                st.bp = saved_bp;
                            }
                            st.sp += 8;
                            plan.actions.insert(
                                va,
                                StackAction::Frame {
                                    action: FrameOp::Restore(r.number() as u8),
                                    before,
                                    after: st.sp,
                                },
                            );
                        } else if !is_callee_saved(r, pe)
                            && st.sp < 0
                            && !st
                                .saves
                                .last()
                                .is_some_and(|(slot, _, _)| *slot < st.sp + 8)
                        {
                            // Caller-saved scratch pop cleaning up a pushed stack arg
                            // without crossing any active callee-saved slot.
                            st.sp += 8;
                            plan.actions.insert(
                                va,
                                StackAction::PopCleanup {
                                    reg: r,
                                    before,
                                    after: st.sp,
                                },
                            );
                        } else {
                            plan.fail(va, "unbalanced caller frame: unmatched pop");
                            return plan;
                        }
                    }
                    Code::Leaveq if plain => {
                        let Some(target_bp) = st.bp else {
                            plan.fail(
                                va,
                                "unbalanced caller frame: unknown frame pointer at leave",
                            );
                            return plan;
                        };
                        if target_bp < st.sp
                            || target_bp > 0
                            || st
                                .saves
                                .last()
                                .is_some_and(|(slot, _, _)| *slot < target_bp)
                        {
                            plan.fail(
                                va,
                                "unbalanced caller frame: leave crosses callee-saved slot",
                            );
                            return plan;
                        }
                        st.sp = target_bp;
                        let Some(&(slot, saved_r, saved_bp)) = st.saves.last() else {
                            plan.fail(va, "unbalanced caller frame: leave without saved rbp");
                            return plan;
                        };
                        if slot != st.sp || saved_r != Register::RBP {
                            plan.fail(va, "unbalanced caller frame: mismatched rbp at leave");
                            return plan;
                        }
                        st.saves.pop();
                        st.bp = saved_bp;
                        st.sp += 8;
                        plan.actions.insert(
                            va,
                            StackAction::Frame {
                                action: FrameOp::Restore(Register::RBP.number() as u8),
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    Code::Mov_rm64_r64 | Code::Mov_r64_rm64
                        if plain
                            && ins.op0_kind() == OpKind::Register
                            && ins.op1_kind() == OpKind::Register
                            && ins.op0_register() == Register::RBP
                            && ins.op1_register() == Register::RSP =>
                    {
                        st.bp = Some(st.sp);
                        plan.actions.insert(
                            va,
                            StackAction::Frame {
                                action: FrameOp::Establish,
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    Code::Mov_rm64_r64 | Code::Mov_r64_rm64
                        if plain
                            && ins.op0_kind() == OpKind::Register
                            && ins.op1_kind() == OpKind::Register
                            && ins.op0_register() == Register::RSP
                            && ins.op1_register() == Register::RBP =>
                    {
                        let Some(target_bp) = st.bp else {
                            plan.fail(
                                va,
                                "unbalanced caller frame: unknown frame pointer at release",
                            );
                            return plan;
                        };
                        if target_bp < st.sp
                            || target_bp > 0
                            || st
                                .saves
                                .last()
                                .is_some_and(|(slot, _, _)| *slot < target_bp)
                        {
                            plan.fail(
                                va,
                                "unbalanced caller frame: release crosses callee-saved slot",
                            );
                            return plan;
                        }
                        st.sp = target_bp;
                        plan.actions.insert(
                            va,
                            StackAction::Frame {
                                action: FrameOp::Release,
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32
                        if plain && ins.op0_register() == Register::RSP =>
                    {
                        let imm = if ins.code() == Code::Sub_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        if imm <= 0 || imm > 4096 {
                            plan.fail(va, "unbalanced caller frame: invalid stack allocation");
                            return plan;
                        }
                        st.sp -= imm;
                        plan.actions.insert(
                            va,
                            StackAction::Frame {
                                action: FrameOp::Allocate,
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    Code::Add_rm64_imm8 | Code::Add_rm64_imm32
                        if plain && ins.op0_register() == Register::RSP =>
                    {
                        let imm = if ins.code() == Code::Add_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        if imm <= 0 || st.sp + imm > 0 {
                            plan.fail(va, "unbalanced caller frame: invalid stack release");
                            return plan;
                        }
                        st.sp += imm;
                        // Ensure release did not cross an unrestored callee-saved slot.
                        if st.saves.last().is_some_and(|(slot, _, _)| *slot < st.sp) {
                            plan.fail(
                                va,
                                "unbalanced caller frame: release crosses callee-saved slot",
                            );
                            return plan;
                        }
                        plan.actions.insert(
                            va,
                            StackAction::Frame {
                                action: FrameOp::Release,
                                before,
                                after: st.sp,
                            },
                        );
                    }
                    _ => {
                        // Any other write to RBP (e.g. `mov rbp, fs:[0x28]` scratch use)
                        // invalidates the tracked frame pointer.
                        if st.bp.is_some() {
                            let info = factory.info(&ins);
                            if info.used_registers().iter().any(|u| {
                                writes_access(u.access())
                                    && u.register().full_register() == Register::RBP
                            }) {
                                st.bp = None;
                            }
                        }
                    }
                }
            }

            // Check block terminator exits & propagate `FrameState` to caller successors.
            let last_line = &graph.lines[&block.last];
            let last_ins =
                Decoder::with_ip(64, &last_line.bytes, block.last, DecoderOptions::NONE).decode();
            // Proven non-returning calls/tail-jumps and hardware traps never return to
            // the caller's caller, so active saves / non-zero `sp` are valid at exit.
            if noreturn_vas.contains(&block.last) || trap_vas.contains(&block.last) {
                continue;
            }
            if last_ins.code() == Code::Retnq || tail_vas.contains(&block.last) {
                if st.sp != 0 || !st.saves.is_empty() {
                    plan.fail(block.last, "unbalanced caller frame at exit");
                    return plan;
                }
                continue;
            }
            for edge in graph.outgoing(block.last) {
                if matches!(edge.kind, Kind::Data | Kind::Call) {
                    continue;
                }
                let Some(dst) = edge.to else { continue };
                if !caller_blocks.contains(&dst) {
                    continue;
                }
                if let Some(prev) = entry_states.get(&dst) {
                    if *prev != st {
                        plan.fail(dst, "unbalanced caller frame at merge");
                        return plan;
                    }
                } else {
                    entry_states.insert(dst, st.clone());
                    queue.push_back(dst);
                }
            }
        }

        plan
    }

    /// Rewrite `[rsp + disp]` or established `[rbp + disp]` to entry-relative `[rsp + off]`.
    /// Fails closed (`false`) whenever an active-frame `[rbp + ...]` access is indexed
    /// or not present in `normalized_slots` (never letting it fall through to `Field*`).
    pub(super) fn normalize(&self, va: u64, ins: &mut Instruction) -> bool {
        if matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m) {
            return true;
        }
        match ins.memory_base() {
            Register::RSP => {
                if ins.memory_index() != Register::None {
                    return false;
                }
                let Some(&slot) = self.normalized_slots.get(&va) else {
                    return false;
                };
                ins.set_memory_displacement64(slot as u64);
                true
            }
            Register::RBP => {
                if self.bp_active_vas.contains(&va) {
                    if ins.memory_index() != Register::None {
                        return false;
                    }
                    let Some(&slot) = self.normalized_slots.get(&va) else {
                        return false;
                    };
                    ins.set_memory_base(Register::RSP);
                    ins.set_memory_displacement64(slot as u64);
                    return true;
                }
                true
            }
            _ => true,
        }
    }
}
