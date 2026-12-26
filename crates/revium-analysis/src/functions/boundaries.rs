//! Provenance-tracked function boundary, unwind interval, import, tail-call,
//! and cold-fragment index built directly from immutable image tables.
//!
//! Never invokes `Image::structure()` or `Image::functions()` so it is safe to
//! call from both structural CFG traversal and semantic flow derivation without
//! re-entrancy. Unknown or missing metadata always stays unknown.
use super::*;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Provenance source for a function start or extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundarySource {
    ElfEhFrameFde,
    PePdataRuntimeFunc,
    ElfSymbol,
    PeExport,
    EntryPoint,
    PltThunk,
    GotOrIatSlot,
    Unknown,
}

/// Verified returnability classification for a call or tail-jump target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Returnability {
    /// Callee was proven to have at least one reachable `ret` path.
    ProvenReturns,
    /// Callee is a verified dynamic import (ELF PLT/GOT or PE IAT) matching the
    /// narrow ISO C / POSIX / LSB / Win32 ABI-guaranteed noreturn allowlist.
    ImportedKnownAbiNoReturn,
    /// Callee body was decoded within explicit bounds and proven to have zero
    /// returning paths, zero unresolved transfers, zero unexited cycles, and at
    /// least one reachable proven trap/noreturn exit covering all blocks.
    ProvenBodyNoReturn,
    /// Return behavior is unknown, ambiguous, cyclic, or unverified.
    Unknown,
}

/// Read-only index of verified unwind intervals, defined function starts,
/// dynamic import thunks/slots, and entry metadata for one `Image`.
#[derive(Debug, Default)]
pub struct BoundaryIndex {
    /// Verified half-open unwind intervals `[start, end)`, sorted by `start`.
    unwind_ranges: Vec<(u64, u64)>,
    /// Running prefix maximum of `hi` over `unwind_ranges` for O(log N) exact lookup.
    prefix_max_hi: Vec<u64>,
    unwind_starts: BTreeSet<u64>,
    unwind_source: Option<BoundarySource>,
    /// Defined ELF `STT_FUNC` symbols or PE exports (never PLT stubs or objects).
    symbol_starts: BTreeMap<u64, Vec<String>>,
    /// Verified ELF PLT thunk VA -> clean import name (without `@plt`).
    plt_thunks: BTreeMap<u64, String>,
    /// Verified ELF GOT / PE IAT slot VA -> clean import name.
    import_slots: BTreeMap<u64, String>,
    /// Optional importing library name (e.g. `KERNEL32.dll`) per import slot VA.
    import_slot_libs: BTreeMap<u64, Option<String>>,
    entry: Option<u64>,
    is_pe: bool,
}

impl BoundaryIndex {
    pub fn from_image(image: &Image<'_>) -> Self {
        Self::from_image_with_symbols(image, None)
    }

    /// Build a [`BoundaryIndex`] reusing an already-parsed [`SymbolsReport`]
    /// when supplied (avoids redundant ELF/PE symbol and import parsing).
    pub(crate) fn from_image_with_symbols(
        image: &Image<'_>,
        symbols: Option<&crate::symbols::SymbolsReport>,
    ) -> Self {
        let is_pe = image.header.is_none();
        let entry = image.entry().map(|v| v.0);
        let mut idx = Self {
            is_pe,
            entry,
            ..Default::default()
        };

        // 1. Verified unwind intervals (ELF `.eh_frame` FDEs or PE `.pdata`).
        if is_pe {
            if let Ok(ranges) = image.runtime_ranges(&|| false)
                && !ranges.is_empty()
            {
                idx.unwind_source = Some(BoundarySource::PePdataRuntimeFunc);
                for (lo, hi) in ranges {
                    if lo < hi {
                        idx.unwind_ranges.push((lo, hi));
                        idx.unwind_starts.insert(lo);
                    }
                }
            }
        } else if let Ok(scan) = image.elf_unwind_starts(&|| false)
            && !scan.ranges.is_empty()
        {
            idx.unwind_source = Some(BoundarySource::ElfEhFrameFde);
            for (lo, hi) in scan.ranges {
                if lo < hi {
                    idx.unwind_ranges.push((lo, hi));
                    idx.unwind_starts.insert(lo);
                }
            }
        }
        idx.unwind_ranges.sort_unstable();
        let mut max_hi = 0u64;
        idx.prefix_max_hi = idx
            .unwind_ranges
            .iter()
            .map(|&(_, hi)| {
                max_hi = max_hi.max(hi);
                max_hi
            })
            .collect();

        // 2. Defined function symbols / PE exports (strictly code definitions).
        if is_pe {
            if let Ok((exports, _)) = image.pe_exports_cancellable(&|| false) {
                for (va, names) in exports {
                    idx.symbol_starts.entry(va).or_default().extend(names);
                }
            }
        } else {
            let _ = image.visit_symbols(|sym, is_func| {
                if is_func {
                    let name = escape_name(sym.name);
                    let list = idx.symbol_starts.entry(sym.va.0).or_default();
                    if list.len() < 4 && !list.contains(&name) {
                        list.push(name);
                    }
                }
                Ok(())
            });
        }

        // 3. Verified dynamic import thunks and GOT/IAT slots.
        let owned_report;
        let report_opt = match symbols {
            Some(r) => Some(r),
            None => {
                owned_report = image.symbols_report().ok();
                owned_report.as_ref()
            }
        };
        if let Some(report) = report_opt {
            for imp in &report.imports {
                let clean = imp
                    .name
                    .as_deref()
                    .map(|s| s.strip_suffix("@plt").unwrap_or(s).to_owned())
                    .unwrap_or_else(|| {
                        if let Some(ord) = imp.ordinal {
                            format!("ord_{ord}")
                        } else {
                            format!("import_{:x}", imp.slot_va)
                        }
                    });
                if let Some(tva) = imp.thunk_va {
                    idx.plt_thunks.insert(tva, clean.clone());
                }
                if imp.slot_va != 0 {
                    idx.import_slots.insert(imp.slot_va, clean);
                    idx.import_slot_libs
                        .insert(imp.slot_va, imp.library.clone());
                }
            }
        }

        idx
    }

    pub fn is_pe(&self) -> bool {
        self.is_pe
    }

    pub fn has_unwind(&self) -> bool {
        !self.unwind_ranges.is_empty()
    }

    pub fn plt_thunks(&self) -> &BTreeMap<u64, String> {
        &self.plt_thunks
    }

    pub fn import_slots(&self) -> &BTreeMap<u64, String> {
        &self.import_slots
    }

    pub fn symbol_names(&self, va: u64) -> &[String] {
        self.symbol_starts.get(&va).map_or(&[], Vec::as_slice)
    }

    /// Returns the half-open unwind interval `[start, end)` containing `va`, if any.
    pub fn enclosing_unwind(&self, va: u64) -> Option<(u64, u64)> {
        let pos = self.unwind_ranges.partition_point(|&(lo, _)| lo <= va);
        for i in (0..pos).rev() {
            if self.prefix_max_hi[i] <= va {
                break;
            }
            let (lo, hi) = self.unwind_ranges[i];
            if va < hi {
                return Some((lo, hi));
            }
        }
        None
    }

    /// Returns `Some(name)` when `dst` is a verified ELF PLT thunk.
    pub fn plt_import_name(&self, dst: u64) -> Option<&str> {
        self.plt_thunks.get(&dst).map(String::as_str)
    }

    /// Returns `Some(name)` when `slot_va` is a verified ELF GOT or PE IAT import slot.
    pub fn slot_import_name(&self, slot_va: u64) -> Option<&str> {
        self.import_slots.get(&slot_va).map(String::as_str)
    }

    /// Returns the recorded library name (e.g. `KERNEL32.dll`) for a verified import slot.
    pub fn slot_import_library(&self, slot_va: u64) -> Option<&str> {
        self.import_slot_libs
            .get(&slot_va)
            .and_then(|o| o.as_deref())
    }

    /// Detect a 1-2 instruction GOT/IAT stub (`[endbr64;] jmp [rip+slot]`) directly
    /// from image bytes without requiring `dst` to be pre-walked in `Structure`.
    pub fn got_stub_import(&self, image: &Image<'_>, dst: u64) -> Option<(u64, String)> {
        let mut cur = dst;
        for step in 0..2 {
            let Ok((_, bytes)) = image.executable_bytes(Va(cur)) else {
                return None;
            };
            let ins = Decoder::with_ip(64, bytes, cur, DecoderOptions::NONE).decode();
            if ins.is_invalid() {
                return None;
            }
            if step == 0 && ins.code() == Code::Endbr64 {
                cur = ins.next_ip();
                continue;
            }
            if ins.code() == Code::Jmp_rm64
                && ins.memory_base() == Register::RIP
                && ins.memory_index() == Register::None
            {
                let slot = ins.ip_rel_memory_address();
                if let Some(name) = self.import_slots.get(&slot) {
                    return Some((slot, name.clone()));
                }
            }
            return None;
        }
        None
    }

    /// True if `library` names a standard Windows OS/CRT DLL whose ABI-specified
    /// noreturn exports are guaranteed not to return. Custom/third-party DLLs return false.
    pub fn is_standard_pe_system_dll(library: Option<&str>) -> bool {
        let Some(raw) = library else {
            return false;
        };
        let lower = raw.to_ascii_lowercase();
        let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
        matches!(
            stem,
            "kernel32" | "kernelbase" | "ntdll" | "ucrtbase" | "ucrtbased" | "msvcrt" | "msvcrtd"
        ) || stem.starts_with("msvcr")
            || stem.starts_with("vcruntime140")
            || stem.starts_with("api-ms-win-crt-")
            || stem.starts_with("api-ms-win-core-processthreads-")
            || stem.starts_with("api-ms-win-core-errorhandling-")
    }

    /// Strict narrow allowlist of ISO C / POSIX / LSB / Itanium C++ / Win32 ABI-guaranteed
    /// non-returning functions. Caller MUST gate this on verified dynamic import provenance
    /// (`plt_thunks` or `import_slots`) — never on unverified local/static symbol names.
    /// On PE32+, also verifies that the import originates from a standard Windows OS/CRT DLL.
    pub fn is_standard_abi_noreturn_import_with_lib(
        name: &str,
        library: Option<&str>,
        pe: bool,
    ) -> bool {
        if pe && !Self::is_standard_pe_system_dll(library) {
            return false;
        }
        Self::is_standard_abi_noreturn_import(name, pe)
    }

    pub fn is_standard_abi_noreturn_import(name: &str, pe: bool) -> bool {
        // Common ISO C / CRT guaranteed non-returning functions.
        if matches!(
            name,
            "abort"
                | "exit"
                | "_exit"
                | "_Exit"
                | "quick_exit"
                | "thrd_exit"
                | "longjmp"
                | "_longjmp"
        ) {
            return true;
        }
        if pe {
            // Win32 / Win64 ABI guaranteed non-returning APIs.
            // Explicitly excludes `TerminateProcess` and `RaiseException`, which can return.
            matches!(
                name,
                "ExitProcess"
                    | "ExitThread"
                    | "FatalExit"
                    | "RaiseFailFastException"
                    | "RtlExitUserProcess"
                    | "RtlExitUserThread"
                    | "_CxxThrowException"
                    | "CxxThrowException"
                    | "__fastfail"
            )
        } else {
            // ELF SysV / POSIX / LSB / glibc-fortified / Itanium C++ ABI guaranteed noreturn.
            // Explicitly excludes `error` and `error_at_line`, which return when status == 0.
            matches!(
                name,
                "siglongjmp"
                    | "__longjmp_chk"
                    | "__stack_chk_fail"
                    | "__stack_chk_fail_local"
                    | "__assert_fail"
                    | "__assert_perror_fail"
                    | "__fortify_fail"
                    | "__chk_fail"
                    | "pthread_exit"
                    | "_Unwind_Resume"
                    | "__cxa_throw"
                    | "__cxa_rethrow"
            )
        }
    }

    /// Returns `Some(provenance)` when `dst` carries a `.cold` split symbol name
    /// matching one of `owner`'s defined symbol names. Never absorbs an unrelated
    /// `.cold` symbol into an unnamed owner (stripped binaries use structural unwind checks).
    pub fn is_cold_symbol(&self, owner: u64, dst: u64) -> Option<String> {
        let dst_names = self.symbol_starts.get(&dst)?;
        let owner_names = self.symbol_starts.get(&owner)?;
        for dname in dst_names {
            let is_cold = dname.ends_with(".cold") || dname.contains(".cold.");
            if !is_cold {
                continue;
            }
            for oname in owner_names {
                if let Some(rest) = dname.strip_prefix(oname.as_str())
                    && (rest == ".cold" || rest.starts_with(".cold."))
                {
                    return Some(format!("symbol_cold:{dname}"));
                }
            }
        }
        None
    }

    /// Returns `Some(provenance)` when `dst` is a verified function entry distinct
    /// from `owner` and outside `owner`'s proven unwind extent.
    /// Returns `None` when unwind/symbol metadata does not prove `dst` is an entry.
    pub fn is_verified_sibling_entry(&self, owner: u64, dst: u64) -> Option<&'static str> {
        if dst == owner {
            return None;
        }
        if let Some((o_lo, o_hi)) = self.enclosing_unwind(owner)
            && (o_lo..o_hi).contains(&dst)
        {
            return None;
        }
        if self.unwind_starts.contains(&dst) {
            return Some(match self.unwind_source {
                Some(BoundarySource::PePdataRuntimeFunc) => "pe_pdata_entry",
                _ => "eh_frame_fde_entry",
            });
        }
        if self.symbol_starts.contains_key(&dst) {
            return Some(if self.is_pe {
                "pe_export_entry"
            } else {
                "elf_symbol_entry"
            });
        }
        if self.entry == Some(dst) {
            return Some("image_entry_point");
        }
        None
    }

    /// Returns `Some(provenance)` if `dst` is a cold fragment split out of `owner`
    /// (never fires when both unwind metadata and `.cold` symbols are absent).
    pub fn classify_cold_fragment(
        &self,
        image: &Image<'_>,
        owner: u64,
        dst: u64,
        from_conditional: bool,
    ) -> Option<String> {
        if dst == owner {
            return None;
        }
        if let Some((o_lo, o_hi)) = self.enclosing_unwind(owner)
            && (o_lo..o_hi).contains(&dst)
        {
            return None;
        }
        if let Some(prov) = self.is_cold_symbol(owner, dst) {
            return Some(prov);
        }
        // Without unwind metadata, never invent a cold-fragment split.
        let (o_lo, o_hi) = self.enclosing_unwind(owner)?;
        let (d_lo, d_hi) = self.enclosing_unwind(dst)?;
        if dst != d_lo || (o_lo, o_hi) == (d_lo, d_hi) {
            return None;
        }
        let prefix = if self.is_pe { "pdata" } else { "eh_frame" };

        // Bounded peek of `dst`'s unwind interval (max 32 instructions) to detect:
        // 1. Direct jump back into owner's unwind extent (loopback cold split).
        // 2. Unmatched frame teardown (`pop` of callee-saved reg or `add rsp` never pushed in `dst`).
        // 3. Conditional branch into a prologue-less cold block whose ENTIRE bounded CFG
        //    terminates in proven noreturn/trap with zero unknown/truncated/returning paths.
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([(dst, 0i64, Vec::<Register>::new())]);
        let mut saw_prologue = false;
        let mut saw_noreturn_or_trap = false;
        let mut saw_return = false;
        let mut saw_unknown = false;
        let mut inspected = 0usize;

        while let Some((va, mut sp, mut pushed)) = queue.pop_front() {
            if !(d_lo..d_hi).contains(&va) || !seen.insert((va, sp)) {
                continue;
            }
            if seen.len() > 64 {
                saw_unknown = true;
                break;
            }
            let mut cur = va;
            while (d_lo..d_hi).contains(&cur) {
                if inspected >= 32 {
                    saw_unknown = true;
                    break;
                }
                inspected += 1;
                let Ok((_, bytes)) = image.executable_bytes(Va(cur)) else {
                    saw_unknown = true;
                    break;
                };
                let ins = Decoder::with_ip(64, bytes, cur, DecoderOptions::NONE).decode();
                if ins.is_invalid() {
                    saw_unknown = true;
                    break;
                }
                match ins.code() {
                    Code::Push_r64 if ins.op0_register() != Register::RSP => {
                        saw_prologue = true;
                        sp -= 8;
                        pushed.push(ins.op0_register());
                    }
                    Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32
                        if ins.op0_register() == Register::RSP =>
                    {
                        saw_prologue = true;
                        let imm = if ins.code() == Code::Sub_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        sp -= imm;
                    }
                    Code::Pop_r64 if ins.op0_register() != Register::RSP => {
                        let r = ins.op0_register();
                        if pushed.last().copied() == Some(r) {
                            pushed.pop();
                            sp += 8;
                        } else if is_callee_saved(r, self.is_pe) && sp == 0 {
                            return Some(format!("{prefix}_cold_teardown"));
                        }
                    }
                    Code::Add_rm64_imm8 | Code::Add_rm64_imm32
                        if ins.op0_register() == Register::RSP =>
                    {
                        let imm = if ins.code() == Code::Add_rm64_imm8 {
                            ins.immediate8to64()
                        } else {
                            ins.immediate32to64()
                        };
                        if imm > 0 && sp + imm > 0 {
                            return Some(format!("{prefix}_cold_teardown"));
                        }
                        sp += imm;
                    }
                    _ => {}
                }

                if super::noreturn::is_hardware_trap(&ins, self.is_pe) {
                    saw_noreturn_or_trap = true;
                    break;
                }
                if super::noreturn::is_ambiguous_stop(&ins).is_some() {
                    saw_unknown = true;
                    break;
                }
                match ins.flow_control() {
                    FlowControl::Return => {
                        saw_return = true;
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        if ins.op0_kind() == OpKind::NearBranch64 {
                            let target = ins.near_branch_target();
                            if (o_lo..o_hi).contains(&target) {
                                return Some(format!("{prefix}_cold_loopback"));
                            }
                            if (d_lo..d_hi).contains(&target) {
                                queue.push_back((target, sp, pushed.clone()));
                            } else if self.plt_import_name(target).is_some_and(|n| {
                                Self::is_standard_abi_noreturn_import(n, self.is_pe)
                            }) || self.got_stub_import(image, target).is_some_and(
                                |(slot, n)| {
                                    Self::is_standard_abi_noreturn_import_with_lib(
                                        &n,
                                        self.slot_import_library(slot),
                                        self.is_pe,
                                    )
                                },
                            ) {
                                saw_noreturn_or_trap = true;
                            } else {
                                saw_unknown = true;
                            }
                        } else {
                            saw_unknown = true;
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if ins.code() == Code::Jmp_rm64
                            && ins.memory_base() == Register::RIP
                            && ins.memory_index() == Register::None
                        {
                            let slot = ins.ip_rel_memory_address();
                            if self.slot_import_name(slot).is_some_and(|n| {
                                Self::is_standard_abi_noreturn_import_with_lib(
                                    n,
                                    self.slot_import_library(slot),
                                    self.is_pe,
                                )
                            }) {
                                saw_noreturn_or_trap = true;
                                break;
                            }
                        }
                        saw_unknown = true;
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        if ins.op0_kind() == OpKind::NearBranch64 {
                            let target = ins.near_branch_target();
                            if (o_lo..o_hi).contains(&target) {
                                return Some(format!("{prefix}_cold_loopback"));
                            }
                            if (d_lo..d_hi).contains(&target) {
                                queue.push_back((target, sp, pushed.clone()));
                            } else {
                                saw_unknown = true;
                            }
                        } else {
                            saw_unknown = true;
                        }
                        let next = ins.next_ip();
                        if !(d_lo..d_hi).contains(&next) {
                            saw_unknown = true;
                            break;
                        }
                        cur = next;
                    }
                    FlowControl::Call | FlowControl::IndirectCall => {
                        if self.call_is_standard_noreturn(image, &ins) {
                            saw_noreturn_or_trap = true;
                            break;
                        }
                        let next = ins.next_ip();
                        if !(d_lo..d_hi).contains(&next) {
                            saw_unknown = true;
                            break;
                        }
                        cur = next;
                    }
                    FlowControl::Next => {
                        let next = ins.next_ip();
                        if !(d_lo..d_hi).contains(&next) {
                            saw_unknown = true;
                            break;
                        }
                        cur = next;
                    }
                    _ => {
                        saw_unknown = true;
                        break;
                    }
                }
            }
        }

        if from_conditional && !saw_prologue && saw_noreturn_or_trap && !saw_return && !saw_unknown
        {
            return Some(format!("{prefix}_cold_noreturn"));
        }
        None
    }

    fn call_is_standard_noreturn(&self, image: &Image<'_>, ins: &iced_x86::Instruction) -> bool {
        if ins.code() == Code::Call_rel32_64 {
            let dst = ins.near_branch_target();
            if let Some(name) = self.plt_thunks.get(&dst) {
                return Self::is_standard_abi_noreturn_import(name, self.is_pe);
            }
            if let Some((slot, name)) = self.got_stub_import(image, dst) {
                return Self::is_standard_abi_noreturn_import_with_lib(
                    &name,
                    self.slot_import_library(slot),
                    self.is_pe,
                );
            }
        } else if ins.code() == Code::Call_rm64
            && ins.memory_base() == Register::RIP
            && ins.memory_index() == Register::None
        {
            let slot = ins.ip_rel_memory_address();
            if let Some(name) = self.import_slots.get(&slot) {
                return Self::is_standard_abi_noreturn_import_with_lib(
                    name,
                    self.slot_import_library(slot),
                    self.is_pe,
                );
            }
        }
        false
    }
}

fn is_callee_saved(r: Register, pe: bool) -> bool {
    use Register::*;
    matches!(r, RBX | RBP | R12 | R13 | R14 | R15) || (pe && matches!(r, RSI | RDI))
}
