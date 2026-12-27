//! Conservative hints for entry registers that a closed SSA program reads.
//!
//! A hint only records that an integer argument register held a live-in
//! value at a first use on some path. It is not a function signature: the
//! caller selects the ABI with `pe`, stack-passed arguments are not
//! described, and registers that are not integer arguments in that ABI
//! (scratch and callee-saved registers included) never produce a hint.
//! Missing positions stay missing instead of being renumbered.

use super::{Exit, Op, Program, Slot, Span, Use};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputHint {
    pub position: usize,
    pub register: &'static str,
    pub sites: Vec<Span>,
}
/// Observed symbolic accesses. No external memory is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldHint {
    pub register: &'static str,
    pub offset: i32,
    pub bits: u32,
    pub signed: bool,
    pub write: bool,
    pub sites: Vec<Span>,
}

impl Program {
    /// Integer interpretation at a single instruction. A register can carry
    /// both signed and unsigned uses during one invocation.
    pub fn type_evidence(&self, va: u64) -> Option<&'static str> {
        use Op::*;
        let expr = self
            .nodes
            .iter()
            .flat_map(|n| &n.body)
            .find(|a| a.source.va == va)?
            .expr;
        Some(match expr {
            SignedLt32(..) | SignedLe32(..) | SignedLtImmediate(..) | SignedLeImmediate(..) => {
                "Signed 32-bit comparison"
            }
            UnsignedLt32(..)
            | UnsignedLe32(..)
            | UnsignedLtImmediate(..)
            | UnsignedLeImmediate(..)
            | SelectBelow32(..) => "Unsigned 32-bit comparison",
            ShiftArith32(..) => "Signed 32-bit arithmetic right shift",
            ShiftArith64(..) => "Signed 64-bit arithmetic right shift",
            SignExtend32To64(..) => "Signed 32-bit to 64-bit extension",
            FieldEqualImm32 { .. } => "Little-endian 32-bit field comparison",
            FieldEqualImm64 { .. } => "Little-endian 64-bit field comparison",
            FieldEqualImmSignedOff { .. } => "Signed-offset field comparison",
            WriteFieldSignedOff { .. } => "Signed-offset field store",
            ReadRip32 { .. } => "RIP-relative 32-bit global load",
            ReadRip64 { .. } => "RIP-relative 64-bit global load",
            WriteRip32 { .. } => "RIP-relative 32-bit global store",
            WriteRip64 { .. } => "RIP-relative 64-bit global store",
            CallResult { .. } => "Verified interprocedural call",
            AbiCall { provenance, .. } => match provenance {
                super::super::CallProvenance::VerifiedSummary => "Verified interprocedural call",
                super::super::CallProvenance::ExternalAbiImport => "External import ABI call",
                super::super::CallProvenance::UnverifiedInternalAbi => {
                    "Unverified internal ABI call"
                }
            },
            Borrow32(..) => "Unsigned 32-bit borrow",
            SignExtend(_, w) | SignedField { width: w, .. } => {
                if w.bits() == 8 {
                    "Signed byte to 32 bits"
                } else {
                    "Signed halfword to 32 bits"
                }
            }
            ZeroExtend(_, w) | NarrowField { width: w, .. } => {
                if w.bits() == 8 {
                    "Unsigned byte to 32 bits"
                } else {
                    "Unsigned halfword to 32 bits"
                }
            }
            Quotient32(..) => "Unsigned 32-bit division",
            ScaledRemainder32(..) => "Unsigned 32-bit remainder",
            Address64(..) => "64-bit address",
            SignedLt64(..) | SignedLe64(..) => "Signed 64-bit comparison",
            UnsignedLt64(..) | UnsignedLe64(..) => "Unsigned 64-bit comparison",
            Test64(..) | Equal64(..) => "64-bit zero or equality test",
            Field64 { .. } | WriteField64 { .. } => "Little-endian 64-bit access",
            FloatFromInt {
                src_wide,
                dst_double,
                ..
            } => match (src_wide, dst_double) {
                (true, true) => "Signed 64-bit integer to double",
                (true, false) => "Signed 64-bit integer to float",
                (false, true) => "Signed 32-bit integer to double",
                (false, false) => "Signed 32-bit integer to float",
            },
            op if op.wide_effect() => "64-bit integer",
            Product64(..) | CopyWide(..) => "64-bit product",
            TableWord { .. } | ReadLe32 { .. } => "Little-endian 32-bit word",
            _ => return None,
        })
    }

    pub fn field_hints(&self) -> Vec<FieldHint> {
        let mut groups = Map::new();
        for a in self.nodes.iter().flat_map(|n| &n.body) {
            if let Some((Use::Input(base), offset, bits)) = a.expr.field_signed() {
                groups
                    .entry((
                        super::display::slot(base),
                        offset,
                        bits,
                        matches!(
                            a.expr,
                            Op::SignedField { .. }
                                | Op::FieldLoadSignedOff { signed: true, .. }
                                | Op::FieldLoadExt64 { signed: true, .. }
                                | Op::SignedField32To64 { .. }
                        ),
                        a.expr.is_memory_write(),
                    ))
                    .or_insert_with(Vec::new)
                    .push(a.source);
            }
        }
        groups
            .into_iter()
            .map(
                |((register, offset, bits, signed, write), sites)| FieldHint {
                    register,
                    offset,
                    bits,
                    signed,
                    write,
                    sites,
                },
            )
            .collect()
    }

    pub(crate) fn wide_inputs(&self) -> Set<u8> {
        let mut wide = Set::new();
        for phi in self.nodes.iter().flat_map(|n| &n.phis) {
            if matches!(phi.output.ty, super::Type::Wide64 | super::Type::Address64) {
                for v in phi.incoming.values() {
                    if let Use::Input(r) = v {
                        wide.insert(r.0);
                    }
                }
            }
        }
        for a in self.nodes.iter().flat_map(|n| &n.body) {
            if let Op::CallResult {
                args,
                arg_count,
                wide_args,
                ..
            } = a.expr
            {
                for (i, arg) in args.iter().take(usize::from(arg_count).min(4)).enumerate() {
                    if (wide_args & (1u8 << i)) != 0
                        && let Some(Use::Input(r)) = arg
                    {
                        wide.insert(r.0);
                    }
                }
            } else if let Op::AbiCall {
                args,
                arg_count,
                wide_args,
                pointer_args,
                ..
            } = a.expr
            {
                let wide_or_ptr = wide_args | pointer_args;
                for (i, arg) in args.iter().take(usize::from(arg_count).min(6)).enumerate() {
                    if (wide_or_ptr & (1u8 << i)) != 0
                        && let Some(Use::Input(r)) = arg
                    {
                        wide.insert(r.0);
                    }
                }
            } else if let Op::FloatFromInt { src, src_wide, .. } = a.expr {
                if src_wide && let Use::Input(r) = src {
                    wide.insert(r.0);
                }
            } else if let Some((Use::Input(r), _, _)) = a.expr.field_signed() {
                wide.insert(r.0);
            } else {
                match a.expr {
                    Op::FloatFieldLoad {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::FloatFieldStore {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TestFieldImm {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TestFieldReg {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TableByte {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TableByte16 {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TableWord {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::TableWord4 {
                        base: Use::Input(r),
                        ..
                    }
                    | Op::ZeroFillField16 {
                        base: Use::Input(r),
                        ..
                    } => {
                        wide.insert(r.0);
                    }
                    Op::IndexedLoad { base, index, .. }
                    | Op::IndexedStore { base, index, .. }
                    | Op::IndexedEqualImm { base, index, .. }
                    | Op::IndexedEqualReg { base, index, .. } => {
                        if let Use::Input(r) = base {
                            wide.insert(r.0);
                        }
                        if let Use::Input(r) = index {
                            wide.insert(r.0);
                        }
                    }
                    Op::StaticTableWord {
                        index: Use::Input(r),
                        ..
                    }
                    | Op::StaticTableQword {
                        index: Use::Input(r),
                        ..
                    }
                    | Op::ScaledIndex64(Use::Input(r), ..) => {
                        wide.insert(r.0);
                    }
                    Op::FloatBinField {
                        base: Use::Input(r),
                        ..
                    } => {
                        wide.insert(r.0);
                    }
                    _ => {}
                }
                if a.expr.wide_effect() || a.expr.wide_predicate() {
                    a.expr.map(|v| {
                        if let Use::Input(r) = v {
                            wide.insert(r.0);
                        }
                    });
                }
            }
        }
        wide
    }

    /// Return XMM input slots that are observed strictly as 32-bit `float` (never `double`).
    pub(crate) fn float32_only_inputs(&self) -> Set<u8> {
        let mut f32_uses = Set::new();
        let mut f64_uses = Set::new();
        let mark = |u: Use, is_f32: bool, f32_uses: &mut Set<u8>, f64_uses: &mut Set<u8>| {
            if let Use::Input(r) = u
                && super::super::stack::is_xmm(r)
            {
                if is_f32 {
                    f32_uses.insert(r.0);
                } else {
                    f64_uses.insert(r.0);
                }
            }
        };
        for a in self.nodes.iter().flat_map(|n| &n.body) {
            match a.expr {
                Op::FloatCopy32(x)
                | Op::FloatBinConst32 { lhs: x, .. }
                | Op::FloatFieldStore {
                    source: x,
                    double: false,
                    ..
                }
                | Op::FloatStoreStack {
                    source: x,
                    double: false,
                    ..
                }
                | Op::FloatTruncToInt {
                    src: x,
                    src_double: false,
                    ..
                }
                | Op::FloatConvert {
                    src: x,
                    dst_double: true,
                } => mark(x, true, &mut f32_uses, &mut f64_uses),
                Op::FloatBin32(_, x, y) | Op::FloatCmp32 { lhs: x, rhs: y, .. } => {
                    mark(x, true, &mut f32_uses, &mut f64_uses);
                    mark(y, true, &mut f32_uses, &mut f64_uses);
                }
                Op::FloatCmpConst32 { lhs: x, .. } => {
                    mark(x, true, &mut f32_uses, &mut f64_uses);
                }
                Op::FloatCmpConst64 { lhs: x, .. } => {
                    mark(x, false, &mut f32_uses, &mut f64_uses);
                }
                Op::FloatCopy64(x)
                | Op::FloatBinConst64 { lhs: x, .. }
                | Op::FloatFieldStore {
                    source: x,
                    double: true,
                    ..
                }
                | Op::FloatStoreStack {
                    source: x,
                    double: true,
                    ..
                }
                | Op::FloatTruncToInt {
                    src: x,
                    src_double: true,
                    ..
                }
                | Op::FloatConvert {
                    src: x,
                    dst_double: false,
                } => mark(x, false, &mut f32_uses, &mut f64_uses),
                Op::FloatBin64(_, x, y) | Op::FloatCmp64 { lhs: x, rhs: y, .. } => {
                    mark(x, false, &mut f32_uses, &mut f64_uses);
                    mark(y, false, &mut f32_uses, &mut f64_uses);
                }
                Op::AbiCall {
                    args,
                    arg_count,
                    fp_args,
                    fp_single_mask,
                    import_name,
                    ..
                } => {
                    let known_tys = import_name
                        .as_ref()
                        .and_then(|s| super::fp_abi::known_math_fp_arg_types(s.as_str()));
                    let count = usize::from(arg_count).min(6);
                    for (i, arg) in args.iter().enumerate().take(count) {
                        if (fp_args & (1u8 << i)) == 0 {
                            continue;
                        }
                        let Some(u) = arg else { continue };
                        let is_f32 = (fp_single_mask & (1u8 << i)) != 0
                            || match (u, known_tys) {
                                (Use::Input(r), Some(tys)) if super::super::stack::is_xmm(*r) => {
                                    let xmm_idx = usize::from(r.0 - super::super::stack::XMM_BASE);
                                    tys.get(xmm_idx) == Some(&super::Type::Float32)
                                }
                                _ => false,
                            };
                        mark(*u, is_f32, &mut f32_uses, &mut f64_uses);
                    }
                }
                _ => {}
            }
        }
        f32_uses.difference(&f64_uses).copied().collect()
    }

    /// Summarize observed low words and possible pointers under the chosen ABI.
    pub fn signature_hint(&self, pe: bool) -> String {
        use super::Type;
        let fields = self.field_hints();
        let wide = self.wide_inputs();
        let args = self
            .input_hints(pe)
            .into_iter()
            .map(|h| {
                let ty = if fields.iter().any(|f| f.register == h.register) {
                    "ptr64?"
                } else if wide
                    .iter()
                    .any(|r| super::display::slot(Slot(*r)) == h.register)
                {
                    "word64"
                } else {
                    "word32"
                };
                format!("#{} {ty}", h.position)
            })
            .collect::<Vec<_>>()
            .join(", ");
        let bindings: Map<_, _> = self
            .nodes
            .iter()
            .flat_map(|n| {
                n.phis
                    .iter()
                    .map(|p| p.output)
                    .chain(n.body.iter().map(|a| a.output))
            })
            .map(|b| (b.id, b.ty))
            .collect();
        let exits: Set<_> = self
            .nodes
            .iter()
            .filter_map(|n| match n.exit {
                Exit::Return(Some(Use::Def(id))) => Some(match bindings.get(&id) {
                    Some(Type::Word32) => "eax word32",
                    Some(Type::Wide64) => "rax word64",
                    Some(Type::Address64) => "rax address64",
                    Some(Type::Float32) => "xmm0 float32",
                    Some(Type::Float64) => "xmm0 float64",
                    _ => "?",
                }),
                Exit::Return(_) => Some("?"),
                _ => None,
            })
            .collect();
        let ret_ev = self.return_evidence();
        let result = match ret_ev.kind {
            super::ReturnContractKind::TailCallForwardedUnknown => {
                "tail_call_forwarded_unknown (args & return unknown)"
            }
            super::ReturnContractKind::ObservedExitRegUnverified
                if ret_ev.exit_def_consumed_internally =>
            {
                if exits.len() == 1 {
                    match *exits.first().unwrap() {
                        "eax word32" => "eax word32 (unverified; may be void)",
                        "rax word64" => "rax word64 (unverified; may be void)",
                        "rax address64" => "rax address64 (unverified; may be void)",
                        other => other,
                    }
                } else {
                    "?"
                }
            }
            _ => {
                if exits.len() == 1 {
                    exits.first().unwrap()
                } else {
                    "?"
                }
            }
        };
        let args_display = if ret_ev.kind == super::ReturnContractKind::TailCallForwardedUnknown
            && args.is_empty()
        {
            "forwarded?"
        } else if args.is_empty() {
            "?"
        } else {
            &args
        };
        format!("fn({args_display}) -> {result}")
    }

    /// Only keep phi inputs whose merged value is actually observed.
    pub(super) fn live_inputs(&self) -> Set<usize> {
        let mut used = Set::new();
        let mut pending = Vec::new();
        let mut phis = Map::new();
        for n in &self.nodes {
            for p in &n.phis {
                phis.insert(p.output.id, p);
            }
            for a in &n.body {
                if !matches!(a.expr,Op::Xor32(x,y) if x==y) {
                    a.expr.map(|v| pending.push(v));
                }
            }
            if let Exit::Return(Some(v)) | Exit::Switch { selector: v, .. } = n.exit {
                pending.push(v);
            }
        }
        while let Some(v) = pending.pop() {
            if let Use::Def(id) = v
                && used.insert(id)
                && let Some(p) = phis.get(&id)
            {
                pending.extend(p.incoming.values().copied());
            }
        }
        used
    }
    pub fn input_hints(&self, pe: bool) -> Vec<InputHint> {
        let Some(root) = self.nodes.first() else {
            return vec![];
        };
        let index: Map<_, _> = self.nodes.iter().map(|n| (n.start, n)).collect();
        let live = self.live_inputs();
        // Slot numbers follow the frontend numbering used by display::slot.
        let sysv = [
            (Slot(7), "rdi"),
            (Slot(6), "rsi"),
            (Slot(2), "rdx"),
            (Slot(1), "rcx"),
            (Slot(8), "r8"),
            (Slot(9), "r9"),
        ];
        let win = [
            (Slot(1), "rcx"),
            (Slot(2), "rdx"),
            (Slot(8), "r8"),
            (Slot(9), "r9"),
        ];
        let candidates: &[(Slot, &str)] = if pe { &win } else { &sysv };
        let mut hints = Vec::new();
        for (i, &(slot, register)) in candidates.iter().enumerate() {
            // Traverse once per ABI register. A first read stops only its path.
            let mut sites = Vec::new();
            let mut todo = vec![root];
            let mut visited = Set::new();
            while let Some(n) = todo.pop() {
                if !visited.insert(n.start) {
                    continue;
                }
                if let Some(a) = n.body.iter().find(|a| {
                    if matches!(a.expr,Op::Xor32(x,y) if x==y) {
                        return false;
                    }
                    let mut uses = false;
                    a.expr.map(|v| uses |= v == Use::Input(slot));
                    uses
                }) {
                    sites.push(a.source);
                    continue;
                }
                if let Exit::Switch {
                    selector: Use::Input(s),
                    source,
                    ..
                } = n.exit
                    && s == slot
                {
                    sites.push(source);
                    continue;
                }
                for to in n.exit.successors() {
                    let Some(&next) = index.get(&to) else {
                        continue;
                    };
                    if let Some(phi) = next.phis.iter().find(|p| {
                        live.contains(&p.output.id)
                            && p.incoming.get(&n.start) == Some(&Use::Input(slot))
                    }) {
                        // Prefer a concrete first read in the loop to an implicit
                        // fall-through address that does not read this register.
                        let site = next
                            .dominators
                            .contains(&n.start)
                            .then(|| {
                                next.body.iter().find(|a| {
                                    let mut read = false;
                                    a.expr.map(|v| read |= v == Use::Def(phi.output.id));
                                    read && !matches!(a.expr,Op::Xor32(x,y) if x==y)
                                })
                            })
                            .flatten()
                            .map_or(n.end, |a| a.source);
                        sites.push(site);
                    } else {
                        todo.push(next)
                    }
                }
            }
            sites.sort_by_key(|site| (site.va, site.file, site.len));
            sites.dedup();
            if !sites.is_empty() {
                hints.push(InputHint {
                    position: i + 1,
                    register,
                    sites,
                });
            }
        }
        hints
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::support::preview::arithmetic;
    use super::super::Flow;
    use crate::Image;

    fn hints(pe: bool, code: &[u8]) -> Vec<(usize, &'static str, Vec<u64>)> {
        let bytes = arithmetic(pe, code);
        let report = Image::parse(&bytes)
            .expect("parse fixture")
            .explain(None)
            .expect("explain fixture");
        let Flow::Ready(program) = &report.flow else {
            panic!("fixture flow is not ready")
        };
        let root = program.nodes[0].start;
        program
            .input_hints(pe)
            .into_iter()
            .map(|hint| {
                (
                    hint.position,
                    hint.register,
                    hint.sites.iter().map(|site| site.va - root).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn missing_sysv_first_position_is_preserved() {
        // mov eax, esi; add eax, esi; ret. The add is a second use.
        let code = [0x89, 0xf0, 0x01, 0xf0, 0xc3];
        assert_eq!(hints(false, &code), vec![(2, "rsi", vec![0])]);
        assert_eq!(hints(true, &code), Vec::new());
    }

    #[test]
    fn positions_follow_the_selected_abi() {
        // mov eax, ecx; mov eax, r9d; ret.
        let code = [0x89, 0xc8, 0x44, 0x89, 0xc8, 0xc3];
        assert_eq!(
            hints(false, &code),
            vec![(4, "rcx", vec![0]), (6, "r9", vec![2])]
        );
        assert_eq!(
            hints(true, &code),
            vec![(1, "rcx", vec![0]), (4, "r9", vec![2])]
        );
    }

    #[test]
    fn xor_self_does_not_read_an_input() {
        // xor ecx, ecx; mov eax, esi; add eax, ecx; ret.
        let code = [0x31, 0xc9, 0x89, 0xf0, 0x01, 0xc8, 0xc3];
        assert_eq!(hints(false, &code), vec![(2, "rsi", vec![2])]);
        assert_eq!(hints(true, &code), Vec::new());
    }

    #[test]
    fn scratch_and_callee_saved_registers_are_not_hints() {
        // add eax, ebx; ret. Neither register is an integer argument.
        let code = [0x01, 0xd8, 0xc3];
        assert_eq!(hints(false, &code), Vec::new());
        assert_eq!(hints(true, &code), Vec::new());
    }

    #[test]
    fn phi_incoming_from_the_untouched_arm_is_the_site() {
        // mov edx, eax only on the fall-through arm; the jne arm reaches
        // the join with the entry rdx intact, then xor eax, edx uses the
        // join phi. Its site is the end of that untouched arm block.
        let code = [
            0x89, 0xf8, 0x39, 0xf7, 0x75, 0x04, 0x89, 0xc2, 0xeb, 0x02, 0x89, 0xc3, 0x31, 0xd0,
            0xc3,
        ];
        assert_eq!(
            hints(false, &code),
            vec![
                (1, "rdi", vec![0]),
                (2, "rsi", vec![2]),
                (3, "rdx", vec![10])
            ]
        );
        assert_eq!(hints(true, &code), vec![(2, "rdx", vec![10])]);
    }

    #[test]
    fn first_use_on_each_arm_is_reported() {
        // xor eax, edx on one arm and sub eax, edx on the other.
        let code = [
            0x89, 0xf8, 0x39, 0xf7, 0x75, 0x04, 0x31, 0xd0, 0xeb, 0x02, 0x29, 0xd0, 0xc3,
        ];
        assert_eq!(
            hints(false, &code),
            vec![
                (1, "rdi", vec![0]),
                (2, "rsi", vec![2]),
                (3, "rdx", vec![6, 10])
            ]
        );
    }

    #[test]
    fn duplicate_operands_share_one_site() {
        // add edi, edi; ret.
        let code = [0x01, 0xff, 0xc3];
        assert_eq!(hints(false, &code), vec![(1, "rdi", vec![0])]);
    }

    #[test]
    fn written_loop_counter_is_not_an_input() {
        // The post-test sum loop: ecx is loaded with a constant before the
        // loop, so only rdi (entry) and rsi (loop compare) are observed.
        let code = [
            0x89, 0xf8, 0xb9, 0, 0, 0, 0, 0x01, 0xc8, 0x83, 0xc1, 1, 0x39, 0xf1, 0x75, 0xf7, 0xc3,
        ];
        assert_eq!(
            hints(false, &code),
            vec![(1, "rdi", vec![0]), (2, "rsi", vec![12])]
        );
        assert_eq!(hints(true, &code), Vec::new());
    }

    #[test]
    fn switch_selector_phi_is_kept_live_and_hinted() {
        use super::super::{Assign, Binding, Exit, Node, Op, Phi, Program, Span, Type, Use};
        use crate::semantics::Slot;
        use std::collections::{BTreeMap, BTreeSet};

        let sp = |va: u64, len: u8| Span { va, file: va, len };
        let phi = Phi {
            output: Binding {
                id: 1,
                ty: Type::Word32,
                slot: Slot(7),
            },
            incoming: BTreeMap::from([(0x100, Use::Input(Slot(7))), (0x110, Use::Def(0))]),
        };
        let program = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: BTreeMap::new(),
            nodes: vec![
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x100,
                    dominators: BTreeSet::from([0x100]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::If {
                        condition: Use::Input(Slot(16)),
                        yes: 0x110,
                        no: 0x120,
                    },
                    end: sp(0x104, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x110,
                    dominators: BTreeSet::from([0x100, 0x110]),
                    phis: vec![],
                    body: vec![Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: Slot(7),
                        },
                        source: sp(0x110, 5),
                        expr: Op::Constant32(1),
                    }],
                    exit: Exit::Next(0x120),
                    end: sp(0x115, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x120,
                    dominators: BTreeSet::from([0x100, 0x120]),
                    phis: vec![phi],
                    body: vec![],
                    exit: Exit::Switch {
                        selector: Use::Def(1),
                        default: 0x130,
                        cases: vec![(0, 0x140), (1, 0x150)],
                        table: sp(0x2000, 8),
                        source: sp(0x128, 2),
                        clobbered_mask: 0,
                        default_edge: false,
                    },
                    end: sp(0x128, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x130,
                    dominators: BTreeSet::from([0x100, 0x120, 0x130]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::Return(None),
                    end: sp(0x130, 1),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x140,
                    dominators: BTreeSet::from([0x100, 0x120, 0x140]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::Return(None),
                    end: sp(0x140, 1),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x150,
                    dominators: BTreeSet::from([0x100, 0x120, 0x150]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::Return(None),
                    end: sp(0x150, 1),
                },
            ],
        };
        assert!(program.live_inputs().contains(&1));
        assert!(program.live_inputs().contains(&0));
        let h = program.input_hints(false);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].register, "rdi");
        assert_eq!(h[0].sites, vec![sp(0x104, 2)]);
    }
}
