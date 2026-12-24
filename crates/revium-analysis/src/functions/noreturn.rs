//! Bounded, cycle-safe, inductive returnability prover for R4.18.5.
//!
//! Strictly separates:
//! - Verified dynamic standard-ABI noreturn imports (`ImportedKnownAbiNoReturn`)
//! - Body-proven non-returning local functions (`ProvenBodyNoReturn`)
//! - Proven returning functions (`ProvenReturns`)
//! - Uncertain, cyclic, or unverified targets (`Unknown`)
//!
//! Never guesses non-return from a symbol name, never marks mutual/self recursion
//! or infinite loops as non-returning, and never invokes `Image::structure()`.
use super::boundaries::{BoundaryIndex, Returnability};
use crate::{Image, Va};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_PROOF_DEPTH: usize = 8;
const MAX_CALLEE_BLOCKS: usize = 64;
const MAX_CALLEE_INSNS: usize = 256;

/// Architectural hardware traps that unconditionally halt normal control flow.
pub fn is_hardware_trap(ins: &Instruction, pe: bool) -> bool {
    ins.code() == Code::Ud2 || (pe && ins.code() == Code::Int_imm8 && ins.immediate8() == 0x29)
}

/// Instructions whose continuation is ambiguous/privileged and must NOT fall through
/// or be claimed as normal returning flow.
pub fn is_ambiguous_stop(ins: &Instruction) -> Option<&'static str> {
    match ins.code() {
        Code::Int3 => Some("ambiguous_instruction:int3"),
        Code::Hlt => Some("ambiguous_instruction:hlt"),
        _ => None,
    }
}

/// Memoized returnability prover bound to one immutable `Image` and `BoundaryIndex`.
pub struct ReturnabilityProver<'a> {
    image: &'a Image<'a>,
    boundaries: &'a BoundaryIndex,
    cache: BTreeMap<u64, Returnability>,
}

impl<'a> ReturnabilityProver<'a> {
    pub fn new(image: &'a Image<'a>, boundaries: &'a BoundaryIndex) -> Self {
        Self {
            image,
            boundaries,
            cache: BTreeMap::new(),
        }
    }

    /// Classify a verified ELF GOT or PE IAT import slot (`call/jmp [rip+slot]`).
    pub fn prove_import_slot(&self, slot_va: u64) -> Option<(String, Returnability)> {
        let name = self.boundaries.slot_import_name(slot_va)?;
        let lib = self.boundaries.slot_import_library(slot_va);
        let ret = if BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            name,
            lib,
            self.boundaries.is_pe(),
        ) {
            Returnability::ImportedKnownAbiNoReturn
        } else {
            Returnability::Unknown
        };
        Some((name.to_owned(), ret))
    }

    /// Classify a direct `call` or `jmp` target VA, returning `(Returnability, optional_import_name)`.
    pub fn prove_direct_target(&mut self, target: u64) -> (Returnability, Option<String>) {
        // 1. Verified ELF PLT thunk (dynamic import).
        if let Some(name) = self.boundaries.plt_import_name(target) {
            let ret =
                if BoundaryIndex::is_standard_abi_noreturn_import(name, self.boundaries.is_pe()) {
                    Returnability::ImportedKnownAbiNoReturn
                } else {
                    Returnability::Unknown
                };
            return (ret, Some(name.to_owned()));
        }
        // 2. Verified 1-2 instruction GOT/IAT stub (`[endbr64;] jmp [rip+slot]`).
        if let Some((slot, name)) = self.boundaries.got_stub_import(self.image, target) {
            let lib = self.boundaries.slot_import_library(slot);
            let ret = if BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
                &name,
                lib,
                self.boundaries.is_pe(),
            ) {
                Returnability::ImportedKnownAbiNoReturn
            } else {
                Returnability::Unknown
            };
            return (ret, Some(name));
        }
        // 3. Local function body proof (never uses symbol names!).
        let mut active = BTreeSet::new();
        let ret = self.prove_local_body(target, 0, &mut active);
        (ret, None)
    }

    fn prove_local_body(
        &mut self,
        entry: u64,
        depth: usize,
        active: &mut BTreeSet<u64>,
    ) -> Returnability {
        if depth >= MAX_PROOF_DEPTH {
            return Returnability::Unknown;
        }
        if let Some(&cached) = self.cache.get(&entry) {
            return cached;
        }
        if !active.insert(entry) {
            // Do NOT poison cache when Unknown came from recursion cycle.
            return Returnability::Unknown;
        }
        let result = self.explore_body(entry, depth, active);
        active.remove(&entry);
        // Only cache definitive non-cycle results (and never cache depth-limited Unknown
        // at depth > 0 so proof outcomes remain independent of query order).
        if (active.is_empty() && depth == 0)
            || matches!(
                result,
                Returnability::ProvenReturns | Returnability::ProvenBodyNoReturn
            )
        {
            self.cache.insert(entry, result);
        }
        result
    }

    fn explore_body(
        &mut self,
        entry: u64,
        depth: usize,
        active: &mut BTreeSet<u64>,
    ) -> Returnability {
        let pe = self.boundaries.is_pe();
        let entry_unwind = self.boundaries.enclosing_unwind(entry);

        let mut visited_blocks = BTreeSet::new();
        let mut queue = VecDeque::from([entry]);
        let mut edges: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut reverse_edges: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut terminal_noreturn_blocks = BTreeSet::new();
        let mut saw_unknown = false;
        let mut total_insns = 0usize;

        while let Some(bstart) = queue.pop_front() {
            if !visited_blocks.insert(bstart) {
                continue;
            }
            if visited_blocks.len() > MAX_CALLEE_BLOCKS {
                return Returnability::Unknown;
            }

            let mut cur = bstart;
            let mut steps_in_block = 0usize;
            loop {
                total_insns += 1;
                steps_in_block += 1;
                if total_insns > MAX_CALLEE_INSNS || steps_in_block > MAX_CALLEE_INSNS {
                    return Returnability::Unknown;
                }
                let Ok((_, bytes)) = self.image.executable_bytes(Va(cur)) else {
                    saw_unknown = true;
                    break;
                };
                let ins = Decoder::with_ip(64, bytes, cur, DecoderOptions::NONE).decode();
                if ins.is_invalid() {
                    saw_unknown = true;
                    break;
                }
                if is_hardware_trap(&ins, pe) {
                    terminal_noreturn_blocks.insert(bstart);
                    break;
                }
                if is_ambiguous_stop(&ins).is_some() {
                    saw_unknown = true;
                    break;
                }

                match ins.flow_control() {
                    FlowControl::Return => {
                        return Returnability::ProvenReturns;
                    }
                    FlowControl::Next => {
                        let next = ins.next_ip();
                        if let Some((lo, hi)) = entry_unwind
                            && (lo..hi).contains(&cur)
                            && !(lo..hi).contains(&next)
                        {
                            saw_unknown = true;
                            break;
                        }
                        if visited_blocks.contains(&next) {
                            edges.entry(bstart).or_default().push(next);
                            reverse_edges.entry(next).or_default().push(bstart);
                            break;
                        }
                        cur = next;
                    }
                    FlowControl::ConditionalBranch => {
                        if ins.op0_kind() != OpKind::NearBranch64 {
                            saw_unknown = true;
                            break;
                        }
                        let taken = ins.near_branch_target();
                        let next = ins.next_ip();
                        if let Some((lo, hi)) = entry_unwind
                            && (lo..hi).contains(&cur)
                            && !(lo..hi).contains(&next)
                        {
                            saw_unknown = true;
                            break;
                        }
                        for dst in [taken, next] {
                            edges.entry(bstart).or_default().push(dst);
                            reverse_edges.entry(dst).or_default().push(bstart);
                            if !visited_blocks.contains(&dst) {
                                queue.push_back(dst);
                            }
                        }
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        if ins.op0_kind() != OpKind::NearBranch64 {
                            saw_unknown = true;
                            break;
                        }
                        let dst = ins.near_branch_target();
                        // Check PLT / GOT tail jump first.
                        if let Some(name) = self.boundaries.plt_import_name(dst) {
                            if BoundaryIndex::is_standard_abi_noreturn_import(name, pe) {
                                terminal_noreturn_blocks.insert(bstart);
                            } else {
                                saw_unknown = true;
                            }
                            break;
                        }
                        if let Some((slot, name)) = self.boundaries.got_stub_import(self.image, dst)
                        {
                            let lib = self.boundaries.slot_import_library(slot);
                            if BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
                                &name, lib, pe,
                            ) {
                                terminal_noreturn_blocks.insert(bstart);
                            } else {
                                saw_unknown = true;
                            }
                            break;
                        }
                        // Check sibling tail jump (outside entry's unwind extent & not a cold fragment).
                        if self
                            .boundaries
                            .classify_cold_fragment(self.image, entry, dst, false)
                            .is_none()
                            && self
                                .boundaries
                                .is_verified_sibling_entry(entry, dst)
                                .is_some()
                        {
                            match self.prove_local_body(dst, depth + 1, active) {
                                Returnability::ProvenBodyNoReturn
                                | Returnability::ImportedKnownAbiNoReturn => {
                                    terminal_noreturn_blocks.insert(bstart);
                                }
                                Returnability::ProvenReturns => {
                                    return Returnability::ProvenReturns;
                                }
                                Returnability::Unknown => {
                                    saw_unknown = true;
                                }
                            }
                            break;
                        }
                        // Intra-function jump or cold fragment jump.
                        edges.entry(bstart).or_default().push(dst);
                        reverse_edges.entry(dst).or_default().push(bstart);
                        if !visited_blocks.contains(&dst) {
                            queue.push_back(dst);
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if ins.code() == Code::Jmp_rm64
                            && ins.memory_base() == Register::RIP
                            && ins.memory_index() == Register::None
                        {
                            let slot = ins.ip_rel_memory_address();
                            if let Some((_, Returnability::ImportedKnownAbiNoReturn)) =
                                self.prove_import_slot(slot)
                            {
                                terminal_noreturn_blocks.insert(bstart);
                                break;
                            }
                        }
                        saw_unknown = true;
                        break;
                    }
                    FlowControl::Call => {
                        if ins.op0_kind() != OpKind::NearBranch64 {
                            saw_unknown = true;
                            break;
                        }
                        let target = ins.near_branch_target();
                        let callee_ret = if let Some(name) = self.boundaries.plt_import_name(target)
                        {
                            if BoundaryIndex::is_standard_abi_noreturn_import(name, pe) {
                                Returnability::ImportedKnownAbiNoReturn
                            } else {
                                Returnability::Unknown
                            }
                        } else if let Some((slot, name)) =
                            self.boundaries.got_stub_import(self.image, target)
                        {
                            let lib = self.boundaries.slot_import_library(slot);
                            if BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
                                &name, lib, pe,
                            ) {
                                Returnability::ImportedKnownAbiNoReturn
                            } else {
                                Returnability::Unknown
                            }
                        } else {
                            self.prove_local_body(target, depth + 1, active)
                        };
                        if matches!(
                            callee_ret,
                            Returnability::ImportedKnownAbiNoReturn
                                | Returnability::ProvenBodyNoReturn
                        ) {
                            terminal_noreturn_blocks.insert(bstart);
                            break;
                        }
                        // Callee may return (or is Unknown/cyclic) -> continue at next_ip,
                        // unless next_ip crosses entry's own unwind extent (uncertain exit!).
                        let next = ins.next_ip();
                        if let Some((lo, hi)) = entry_unwind
                            && (lo..hi).contains(&cur)
                            && !(lo..hi).contains(&next)
                        {
                            saw_unknown = true;
                            break;
                        }
                        edges.entry(bstart).or_default().push(next);
                        reverse_edges.entry(next).or_default().push(bstart);
                        if !visited_blocks.contains(&next) {
                            queue.push_back(next);
                        }
                        break;
                    }
                    FlowControl::IndirectCall => {
                        if ins.code() == Code::Call_rm64
                            && ins.memory_base() == Register::RIP
                            && ins.memory_index() == Register::None
                        {
                            let slot = ins.ip_rel_memory_address();
                            if let Some((_, Returnability::ImportedKnownAbiNoReturn)) =
                                self.prove_import_slot(slot)
                            {
                                terminal_noreturn_blocks.insert(bstart);
                                break;
                            }
                        }
                        // Indirect call to unknown or returning import: cannot prove noreturn
                        // unless continuation stays within entry's unwind extent and terminates.
                        let next = ins.next_ip();
                        if let Some((lo, hi)) = entry_unwind
                            && (lo..hi).contains(&cur)
                            && (lo..hi).contains(&next)
                        {
                            edges.entry(bstart).or_default().push(next);
                            reverse_edges.entry(next).or_default().push(bstart);
                            if !visited_blocks.contains(&next) {
                                queue.push_back(next);
                            }
                            break;
                        }
                        saw_unknown = true;
                        break;
                    }
                    _ => {
                        saw_unknown = true;
                        break;
                    }
                }
            }
        }

        if saw_unknown || terminal_noreturn_blocks.is_empty() {
            return Returnability::Unknown;
        }

        // Reverse reachability: EVERY reachable block in `visited_blocks` must have a
        // path to a proven terminal noreturn/trap block (rejects unexited infinite loops).
        let mut can_terminate = BTreeSet::new();
        let mut rqueue: VecDeque<u64> = terminal_noreturn_blocks.iter().copied().collect();
        while let Some(node) = rqueue.pop_front() {
            if !can_terminate.insert(node) {
                continue;
            }
            if let Some(preds) = reverse_edges.get(&node) {
                for &p in preds {
                    if !can_terminate.contains(&p) {
                        rqueue.push_back(p);
                    }
                }
            }
        }

        if can_terminate.len() == visited_blocks.len() {
            Returnability::ProvenBodyNoReturn
        } else {
            Returnability::Unknown
        }
    }
}
