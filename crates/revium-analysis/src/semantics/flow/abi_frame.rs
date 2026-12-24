//! Caller-only ABI frame and stack-escape analyzer for `abi_calls.rs`.
//!
//! Tracks `rsp` deltas across caller-only CFG paths, pairs callee-saved
//! `push`/`pop` saves, recognizes `sub/add rsp, imm` allocations and outgoing
//! stack arguments (`push r64` / `push imm`), normalizes `[rsp+disp]` to
//! entry-relative offsets, and strictly detects escaping stack pointers
//! (`lea reg, [rsp+off]`, `mov reg, rsp`).
use super::super::FrameOp;
use crate::structure::{Kind, Structure};
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, OpKind, Register};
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
    saves: Vec<(i64, Register)>,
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

                // Detect stack pointer escaping into any GPR (`lea [rsp+..]`, `mov reg, rsp/esp`,
                // `push rsp`, `xchg reg, rsp/esp`, or ALU reading rsp/esp into another register).
                let leaks_rsp = (matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                    && (ins.memory_base() == Register::RSP || ins.memory_index() == Register::RSP))
                    || (matches!(
                        ins.code(),
                        Code::Mov_r64_rm64
                            | Code::Mov_rm64_r64
                            | Code::Mov_r32_rm32
                            | Code::Mov_rm32_r32
                    ) && ins.op1_kind() == OpKind::Register
                        && matches!(ins.op1_register(), Register::RSP | Register::ESP))
                    || (matches!(ins.code(), Code::Push_r64)
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == Register::RSP)
                    || (ins.mnemonic() == iced_x86::Mnemonic::Xchg
                        && (matches!(ins.op0_register(), Register::RSP | Register::ESP)
                            || matches!(ins.op1_register(), Register::RSP | Register::ESP)))
                    || (ins.op0_kind() == OpKind::Register
                        && !matches!(ins.op0_register(), Register::RSP | Register::ESP)
                        && ins.op_count() >= 2
                        && ins.op1_kind() == OpKind::Register
                        && matches!(ins.op1_register(), Register::RSP | Register::ESP));
                if leaks_rsp {
                    plan.stack_escaped = true;
                }

                let before = st.sp;
                let plain = !ins.has_lock_prefix()
                    && !ins.has_segment_prefix()
                    && !ins.has_rep_prefix()
                    && !ins.has_repne_prefix();

                // Normalize `[rsp + disp]` memory operands to entry-relative offset.
                // SysV AMD64 allows a 128-byte red zone below `rsp`; Win64 has NO red zone
                // (`disp` must be `>= 0`, i.e., `entry_off >= st.sp`).
                if plain
                    && ins.memory_base() == Register::RSP
                    && ins.memory_index() == Register::None
                    && !matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
                {
                    let disp = ins.memory_displacement64() as i64;
                    let valid_disp = if pe { disp >= 0 } else { disp >= -128 };
                    if valid_disp
                        && let Some(entry_off) = st.sp.checked_add(disp)
                        && let Ok(off32) = i32::try_from(entry_off)
                        && (-128..=-1).contains(&off32)
                    {
                        plan.normalized_slots.insert(va, off32);
                    }
                }

                match ins.code() {
                    Code::Push_r64 if plain && ins.op0_register() != Register::RSP => {
                        let r = ins.op0_register();
                        st.sp -= 8;
                        if is_callee_saved(r, pe) && st.saves.len() < 16 {
                            st.saves.push((st.sp, r));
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
                        if st.saves.last().copied() == Some((st.sp, r)) {
                            st.saves.pop();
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
                            && !st.saves.last().is_some_and(|(slot, _)| *slot < st.sp + 8)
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
                        if st.saves.last().is_some_and(|(slot, _)| *slot < st.sp) {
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
                    _ => {}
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

    /// Rewrite `[rsp + disp]` to entry-relative offset if normalized by this plan.
    pub(super) fn normalize(&self, va: u64, ins: &mut Instruction) -> bool {
        if ins.memory_base() != Register::RSP
            || ins.memory_index() != Register::None
            || matches!(ins.code(), Code::Lea_r64_m | Code::Lea_r32_m)
        {
            return true;
        }
        let Some(&slot) = self.normalized_slots.get(&va) else {
            return false;
        };
        ins.set_memory_displacement64(slot as u64);
        true
    }
}
