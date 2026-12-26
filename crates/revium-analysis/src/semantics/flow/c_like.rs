//! C-like projection of verified values. SSA and the analysis graph stay immutable.
use super::*;
use reduce::Plan;
mod c_valid;
mod cond;
mod expr;
mod fp_expr;
mod int_expr_r4186;
mod paths;
mod structure;

pub use c_valid::{CValidCallee, CValidOutput};

fn ty(t: Type) -> &'static str {
    match t {
        Type::Word32 => "uint32_t",
        Type::Wide64 => "uint64_t",
        Type::Address64 => "uintptr_t",
        Type::Bool => "bool",
        Type::Float32 => "float",
        Type::Float64 => "double",
    }
}

fn variable(b: Binding) -> String {
    let prefix = match b.ty {
        Type::Bool => "test",
        Type::Wide64 => "wide",
        Type::Address64 => "address",
        Type::Float32 | Type::Float64 => "fp",
        Type::Word32 if b.slot.0 > 16 => "saved",
        Type::Word32 => "value",
    };
    format!("{prefix}{}", b.id)
}

fn has_outer_cast(s: &str, cast_prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(cast_prefix) else {
        return false;
    };
    if !rest.starts_with('(') {
        // Bare identifier/literal cast like `(uint32_t)arg1` or `(uint32_t)read_le64(...)`.
        return !rest.contains(|c: char| {
            matches!(
                c,
                '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '<' | '>' | '=' | '!' | '?' | ' '
            )
        });
    }
    let mut depth = 0usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx + 1 == rest.len();
                }
            }
            _ => {}
        }
    }
    false
}

fn wrap_u32_cast(s: String) -> String {
    if has_outer_cast(&s, "(uint32_t)") {
        s
    } else {
        format!("(uint32_t){s}")
    }
}

fn wrap_u64_cast(s: String) -> String {
    if has_outer_cast(&s, "(uint64_t)") || has_outer_cast(&s, "(uintptr_t)") {
        s
    } else {
        format!("(uint64_t)({s})")
    }
}

fn fmt_step_rhs(
    op: Op<Use>,
    phi_id: usize,
    word: impl Fn(Use) -> String,
    raw: impl Fn(Use) -> String,
) -> Option<(String, String)> {
    let is_self = |u: Use| u == Use::Def(phi_id);
    match op {
        Op::AddImmediate(x, k) if is_self(x) && k != 0 => Some(("+=".to_owned(), format!("{k}u"))),
        Op::SubImmediate(x, k) if is_self(x) && k != 0 => Some(("-=".to_owned(), format!("{k}u"))),
        Op::AddImm64(x, k) if is_self(x) && k != 0 => Some(("+=".to_owned(), format!("{k}ull"))),
        Op::SubImm64(x, k) if is_self(x) && k != 0 => Some(("-=".to_owned(), format!("{k}ull"))),
        Op::Add32(x, y) if is_self(x) && !is_self(y) => Some(("+=".to_owned(), word(y))),
        Op::Add32(x, y) if is_self(y) && !is_self(x) => Some(("+=".to_owned(), word(x))),
        Op::Sub32(x, y) if is_self(x) && !is_self(y) => Some(("-=".to_owned(), word(y))),
        Op::Add64(x, y) if is_self(x) && !is_self(y) => Some(("+=".to_owned(), raw(y))),
        Op::Add64(x, y) if is_self(y) && !is_self(x) => Some(("+=".to_owned(), raw(x))),
        Op::Sub64(x, y) if is_self(x) && !is_self(y) => Some(("-=".to_owned(), raw(y))),
        Op::StackRmwImm32 {
            op: crate::semantics::MemRmwOp::Add,
            prev,
            imm,
            ..
        } if is_self(prev) && imm != 0 => Some(("+=".to_owned(), format!("{imm}u"))),
        Op::StackRmwImm32 {
            op: crate::semantics::MemRmwOp::Sub,
            prev,
            imm,
            ..
        } if is_self(prev) && imm != 0 => Some(("-=".to_owned(), format!("{imm}u"))),
        _ => None,
    }
}

fn is_ordering_pred(op: Op<Use>) -> bool {
    matches!(
        op,
        Op::SignedLt32(..)
            | Op::SignedLe32(..)
            | Op::UnsignedLt32(..)
            | Op::UnsignedLe32(..)
            | Op::SignedLtImmediate(..)
            | Op::SignedLeImmediate(..)
            | Op::UnsignedLtImmediate(..)
            | Op::UnsignedLeImmediate(..)
            | Op::SignedLt64(..)
            | Op::SignedLe64(..)
            | Op::UnsignedLt64(..)
            | Op::UnsignedLe64(..)
            | Op::SignedLtImm64(..)
            | Op::SignedLeImm64(..)
            | Op::UnsignedLtImm64(..)
            | Op::UnsignedLeImm64(..)
            | Op::Borrow32(..)
    )
}

fn step_rhs_is_loop_invariant(
    op: Op<Use>,
    ind_id: usize,
    loop_defs: &Set<usize>,
    hdr_phi_ids: &Set<usize>,
) -> bool {
    let invariant = |u: Use| match u {
        Use::Input(_) => true,
        Use::Def(id) => !loop_defs.contains(&id) && !hdr_phi_ids.contains(&id),
    };
    let is_self = |u: Use| u == Use::Def(ind_id);
    match op {
        Op::AddImmediate(x, _)
        | Op::SubImmediate(x, _)
        | Op::AddImm64(x, _)
        | Op::SubImm64(x, _) => is_self(x),
        Op::StackRmwImm32 { prev, .. } => is_self(prev),
        Op::Add32(x, y) | Op::Add64(x, y) if is_self(x) => invariant(y),
        Op::Add32(x, y) | Op::Add64(x, y) if is_self(y) => invariant(x),
        Op::Sub32(x, y) | Op::Sub64(x, y) if is_self(x) => invariant(y),
        _ => false,
    }
}

fn c_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

struct Inline {
    text: String,
    sites: Vec<Span>,
}
struct View {
    pe: bool,
    overlay: AnalystOverlay,
    ro_strings: Map<u64, String>,
    plan: Plan,
    inputs: Map<u8, String>,
    input_positions: Map<u8, usize>,
    pointers: Set<u8>,
    wide: Set<u8>,
    float32_inputs: Set<u8>,
    bindings: Map<usize, Binding>,
    var_names: Map<usize, String>,
    used_var_names: Set<String>,
    uses: Map<usize, Vec<Option<u64>>>,
    inline: Map<usize, Inline>,
    declared_phis: Set<usize>,
    rows: Vec<SourceRow>,
}
impl View {
    fn new(p: &Program, pe: bool, overlay: AnalystOverlay) -> Self {
        let plan = Plan::build(p);
        let mut bindings = Map::new();
        let mut uses = Map::<usize, Vec<Option<u64>>>::new();
        let mut inputs = Map::new();
        let mut input_positions = Map::new();
        let mut pointers = Set::new();
        let hints = p.input_hints(pe);
        let live = p.live_inputs();
        let mut used_var_names = Set::<String>::new();
        let mut observe = |v, site| match v {
            Use::Input(r) => {
                let reg = display::slot(r);
                let pos = hints.iter().find(|h| h.register == reg).map(|h| h.position);
                if let Some(p) = pos {
                    input_positions.entry(r.0).or_insert(p);
                }
                inputs.entry(r.0).or_insert_with(|| {
                    if let Some(ov) = overlay.param_override(r, pos, pe)
                        && let Some(name) = ov.name
                    {
                        let base = if overlay::is_reserved_ssa_name(&name) {
                            format!("{name}_ov")
                        } else {
                            name
                        };
                        let mut candidate = base.clone();
                        let mut suffix = 2usize;
                        while used_var_names.contains(&candidate) {
                            candidate = format!("{base}_{suffix}");
                            suffix += 1;
                        }
                        used_var_names.insert(candidate.clone());
                        return candidate;
                    }
                    let default = pos.map_or_else(|| format!("in_{reg}"), |p| format!("arg{p}"));
                    used_var_names.insert(default.clone());
                    default
                });
            }
            Use::Def(id) => uses.entry(id).or_default().push(site),
        };
        for n in &p.nodes {
            for phi in &n.phis {
                if !live.contains(&phi.output.id) {
                    continue;
                }
                bindings.insert(phi.output.id, phi.output);
                // A merge observes the previous iteration or another block.
                // Never substitute through the edge, including self-latches.
                for v in phi.incoming.values() {
                    observe(*v, None);
                }
            }
            for a in &n.body {
                let id = a.output.id;
                bindings.insert(id, a.output);
                if let Some((Use::Input(r), _, _)) = a.expr.field_signed() {
                    pointers.insert(r.0);
                }
                if let Op::FloatFieldLoad {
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
                } = a.expr
                {
                    pointers.insert(r.0);
                }
                if plan.dead_absorbed.contains(&id) {
                    // Retain original ABI input observations even when an
                    // argument is folded to a constant (e.g. `x << 20 << 16 -> 0`),
                    // without inflating `Use::Def` counts for inlining.
                    a.expr.map(|v| {
                        if matches!(v, Use::Input(_)) {
                            observe(v, Some(n.start));
                        }
                    });
                    continue;
                }
                plan.exprs[&id].map(|v| observe(v, Some(n.start)));
            }
            if let Exit::If { condition: v, .. }
            | Exit::Switch { selector: v, .. }
            | Exit::Return(Some(v)) = n.exit
            {
                observe(v, Some(n.start));
            }
        }
        Self {
            pe,
            overlay,
            ro_strings: p.ro_strings.clone(),
            plan,
            inputs,
            input_positions,
            pointers,
            wide: p.wide_inputs(),
            float32_inputs: p.float32_only_inputs(),
            bindings,
            var_names: Map::new(),
            used_var_names,
            uses,
            inline: Map::new(),
            declared_phis: Set::new(),
            rows: vec![],
        }
    }
    fn var_name(&self, b: Binding) -> String {
        self.var_names
            .get(&b.id)
            .cloned()
            .unwrap_or_else(|| variable(b))
    }
    fn allocate_var_name(&mut self, b: Binding, preferred: Option<&str>) -> String {
        if let Some(existing) = self.var_names.get(&b.id) {
            return existing.clone();
        }
        if let Some(pref) = preferred {
            let base = if overlay::is_reserved_ssa_name(pref) {
                format!("{pref}_ov")
            } else {
                pref.to_owned()
            };
            let mut candidate = base.clone();
            let mut suffix = 2usize;
            while self.used_var_names.contains(&candidate) {
                candidate = format!("{base}_{suffix}");
                suffix += 1;
            }
            self.used_var_names.insert(candidate.clone());
            self.var_names.insert(b.id, candidate.clone());
            return candidate;
        }
        variable(b)
    }
    fn raw(&self, v: Use) -> String {
        match v {
            Use::Def(id) => self
                .inline
                .get(&id)
                .map_or_else(|| self.var_name(self.bindings[&id]), |e| e.text.clone()),
            Use::Input(s) => self.inputs[&s.0].clone(),
        }
    }
    fn word(&self, v: Use) -> String {
        let wide = match v {
            Use::Def(id) => matches!(self.bindings[&id].ty, Type::Address64 | Type::Wide64),
            Use::Input(s) => self.pointers.contains(&s.0) || self.wide.contains(&s.0),
        };
        if wide {
            wrap_u32_cast(self.raw(v))
        } else {
            self.raw(v)
        }
    }
    fn signature(&self, p: &Program) -> String {
        let mut args = self
            .inputs
            .iter()
            .map(|(slot, name)| {
                let pos = self.input_positions.get(slot).copied();
                let default_kind = if crate::semantics::stack::is_xmm(Slot(*slot)) {
                    if self.float32_inputs.contains(slot) {
                        "float"
                    } else {
                        "double"
                    }
                } else if self.pointers.contains(slot) {
                    "uintptr_t"
                } else if self.wide.contains(slot) {
                    "uint64_t"
                } else {
                    "uint32_t"
                };
                let kind = self
                    .overlay
                    .param_override(Slot(*slot), pos, self.pe)
                    .and_then(|ov| ov.ty)
                    .unwrap_or_else(|| default_kind.to_owned());
                ((pos.unwrap_or(99), name.as_str()), format!("{kind} {name}"))
            })
            .collect::<Vec<_>>();
        args.sort_by_key(|(key, _)| *key);
        let args = args
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>()
            .join(", ");
        let returns = p
            .nodes
            .iter()
            .filter_map(|n| match n.exit {
                Exit::Return(Some(Use::Def(id))) => Some(ty(self.bindings[&id].ty)),
                Exit::Return(_) => Some("unknown"),
                _ => None,
            })
            .collect::<Set<_>>();
        let result = if returns.len() == 1 {
            *returns.first().unwrap()
        } else if returns.is_empty()
            && p.nodes
                .iter()
                .any(|n| matches!(n.exit, Exit::NoReturn | Exit::Trap))
        {
            "void"
        } else {
            "unknown"
        };
        let fn_name = self.overlay.function_name(p.nodes[0].start);
        format!("{result} {fn_name}({args}) {{")
    }
    fn push(&mut self, depth: usize, site: Span, text: impl Into<String>) {
        self.rows.push(presentation::row(depth, site, text.into()));
    }
    fn sites(&self, site: Span, v: Use) -> Vec<Span> {
        let mut sites = vec![site];
        if let Use::Def(id) = v
            && let Some(e) = self.inline.get(&id)
        {
            sites.extend(e.sites.iter().copied().filter(|s| *s != site));
        }
        sites
    }
    fn body_skipping(&mut self, n: &Node, depth: usize, skip_id: Option<usize>) {
        if let Some(m) = n.marker {
            self.push(depth, m, "// entry marker");
        }
        let start = self.rows.len();
        for (pos, a) in n.body.iter().enumerate() {
            let id = a.output.id;
            if Some(id) == skip_id
                || self.plan.dead_absorbed.contains(&id)
                || (self.plan.absorbed.contains(&id) && !self.uses.contains_key(&id))
            {
                continue;
            }
            let op = self.plan.exprs[&id];
            let mut text = if let Op::CallResult {
                target,
                args,
                arg_count,
                wide_args,
                ..
            } = op
            {
                let rendered = (0..usize::from(arg_count).min(4))
                    .filter_map(|i| {
                        args[i].map(|v| {
                            if (wide_args & (1u8 << i)) != 0 {
                                self.raw(v)
                            } else {
                                self.word(v)
                            }
                        })
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let callee_name = self.overlay.function_name(target);
                format!("{callee_name}({rendered})")
            } else if let Op::AbiCall {
                target,
                args,
                arg_count,
                wide_args,
                fp_args,
                provenance,
                import_name,
                ..
            } = op
            {
                let mut parts: Vec<String> = (0..usize::from(arg_count).min(6))
                    .map(|i| {
                        args[i].map_or_else(
                            || "/* clobbered_arg */".to_owned(),
                            |v| {
                                if (fp_args & (1u8 << i)) != 0 || (wide_args & (1u8 << i)) != 0 {
                                    self.raw(v)
                                } else {
                                    self.word(v)
                                }
                            },
                        )
                    })
                    .collect();
                if provenance != crate::semantics::CallProvenance::VerifiedSummary
                    && parts.is_empty()
                {
                    parts.push("...".to_owned());
                }
                let rendered = parts.join(", ");
                let callee_name = import_name
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_else(|| self.overlay.function_name(target));
                format!("{callee_name}({rendered})")
            } else if let Op::Address64(va) = op
                && let Some(s) = self.ro_strings.get(&va)
            {
                c_escape_string(s)
            } else {
                expr::render(
                    op,
                    |v| self.word(v),
                    |v| {
                        let raw = self.raw(v);
                        if (op.wide_effect() || op.wide_predicate())
                            && matches!(v, Use::Def(id) if self.bindings[&id].ty == Type::Word32)
                        {
                            wrap_u64_cast(raw)
                        } else {
                            raw
                        }
                    },
                )
            };
            let is_ro_string = matches!(op, Op::Address64(va) if self.ro_strings.contains_key(&va));
            let field_ov = op.field_signed().and_then(|(base, offset, _)| match base {
                Use::Input(slot) => self
                    .overlay
                    .field_override(slot, i64::from(offset), self.pe),
                _ => None,
            });
            if !n.frame.is_empty()
                && matches!(
                    op,
                    Op::Store32 { .. }
                        | Op::Store64 { .. }
                        | Op::StoreImm32 { .. }
                        | Op::StackRmw32 { .. }
                        | Op::StackRmwImm32 { .. }
                        | Op::ZeroFillStack16 { .. }
                        | Op::StackAddr { .. }
                        | Op::StoreImm64 { .. }
                        | Op::StackLoadBarrier { .. }
                )
            {
                text = text.replace("rsp", "entry_rsp");
            }
            let mut sites = self.plan.evidence[&id].clone();
            if matches!(op, Op::Borrow32(..) | Op::ScaledRemainder32(..)) {
                sites.push(n.body[pos - 1].source);
            }
            if matches!(op, Op::SelectBelow32(..))
                && let Op::Select32(Use::Def(c), ..) = n.body[pos - 1].expr
            {
                sites.extend_from_slice(&self.plan.evidence[&c]);
            }
            op.map(|v| {
                if let Use::Def(i) = v
                    && let Some(e) = self.inline.get(&i)
                {
                    sites.extend_from_slice(&e.sites);
                }
            });
            if let Op::Reload {
                source: Use::Def(store),
                ..
            }
            | Op::StackBinOp32 {
                source: Use::Def(store),
                ..
            } = op
                && let Some(ev) = self.plan.evidence.get(&store)
            {
                sites.extend_from_slice(ev);
            }
            sites.sort_unstable_by_key(|s| s.va);
            sites.dedup();
            if op.is_memory_write() {
                let comment = field_ov
                    .as_ref()
                    .map_or_else(String::new, |ov| format!(" /* {} */", ov.raw_spec));
                self.rows.push(SourceRow {
                    depth,
                    origins: sites,
                    text: format!("{text};{comment}"),
                });
                continue;
            }
            let effect = matches!(
                op,
                Op::TableByte { .. }
                    | Op::TableByte16 { .. }
                    | Op::TableWord { .. }
                    | Op::TableWord4 { .. }
                    | Op::StaticTableWord { .. }
                    | Op::SignedField { .. }
                    | Op::SignedField32To64 { .. }
                    | Op::FieldLoadSignedOff { .. }
                    | Op::FieldLoadExt64 { .. }
                    | Op::TestFieldImm { .. }
                    | Op::TestFieldReg { .. }
                    | Op::FieldBinOpReg { .. }
                    | Op::IndexedLoad { .. }
                    | Op::IndexedEqualImm { .. }
                    | Op::IndexedEqualReg { .. }
                    | Op::Quotient32(..)
                    | Op::Div64(..)
                    | Op::ReadLe32 { .. }
                    | Op::ReadRip64 { .. }
                    | Op::ReadRip32 { .. }
                    | Op::WriteRip32 { .. }
                    | Op::WriteRip64 { .. }
                    | Op::WriteFieldSignedOff { .. }
                    | Op::FieldEqualImmSignedOff { .. }
                    | Op::FloatConst32 { .. }
                    | Op::FloatConst64 { .. }
                    | Op::FloatFieldLoad { .. }
                    | Op::FloatReloadStack { .. }
                    | Op::FloatStoreStack { .. }
                    | Op::Field32 { .. }
                    | Op::Field64 { .. }
                    | Op::NarrowField { .. }
                    | Op::FieldEqualImm32 { .. }
                    | Op::FieldEqualImm64 { .. }
                    | Op::FieldEqualImmNarrow { .. }
                    | Op::FieldUnsignedLtImm32 { .. }
                    | Op::FieldEqualReg { .. }
                    | Op::CallResult { .. }
                    | Op::AbiCall { .. }
                    | Op::Store32 { .. }
                    | Op::Store64 { .. }
                    | Op::StoreImm32 { .. }
                    | Op::StackRmw32 { .. }
                    | Op::StackRmwImm32 { .. }
                    | Op::StackBinOp32 { .. }
                    | Op::StackRmw64 { .. }
                    | Op::StackBinOp64 { .. }
                    | Op::ZeroFillField16 { .. }
                    | Op::ZeroFillStack16 { .. }
                    | Op::ReadStackCanary
                    | Op::SubStackCanary(..)
                    | Op::XorStackCanary(..)
                    | Op::Reload { .. }
                    | Op::StackAddr { .. }
                    | Op::StoreImm64 { .. }
                    | Op::StackLoadBarrier { .. }
            );
            // Move only a pure single-use tree within the defining block.
            // A read or store is always printed exactly once, even if unused.
            // Keep the selection and address visible as distinct evidence sites.
            if !effect
                && !matches!(op, Op::SelectBelow32(..) | Op::Address64(..))
                && self
                    .uses
                    .get(&id)
                    .is_some_and(|v| v.as_slice() == [Some(n.start)])
                && text.len() <= 80
                && sites.len() <= 8
            {
                self.inline.insert(id, Inline { text, sites });
            } else {
                let b = a.output;
                let (decl_ty, decl_name, comment) = if is_ro_string {
                    ("const char *".to_owned(), self.var_name(b), String::new())
                } else if let Some(ov) = field_ov {
                    if op.is_predicate() {
                        (
                            ty(b.ty).to_owned(),
                            self.var_name(b),
                            format!(" /* {} */", ov.raw_spec),
                        )
                    } else {
                        let chosen_ty = ov.ty.unwrap_or_else(|| ty(b.ty).to_owned());
                        let chosen_name = self.allocate_var_name(b, ov.name.as_deref());
                        let c = if ov.name.is_none() && chosen_ty == ty(b.ty) {
                            format!(" /* {} */", ov.raw_spec)
                        } else {
                            String::new()
                        };
                        (chosen_ty, chosen_name, c)
                    }
                } else {
                    let c = if let Op::AbiCall {
                        provenance, tail, ..
                    } = op
                    {
                        let base = match provenance {
                            crate::semantics::CallProvenance::VerifiedSummary => "verified_summary",
                            crate::semantics::CallProvenance::ExternalAbiImport => {
                                "external_abi_import"
                            }
                            crate::semantics::CallProvenance::UnverifiedInternalAbi => {
                                "unverified_internal_abi"
                            }
                        };
                        if tail && provenance != crate::semantics::CallProvenance::VerifiedSummary {
                            format!(" /* tail_call_forwarded_unknown; {base} */")
                        } else {
                            format!(" /* {base} */")
                        }
                    } else {
                        String::new()
                    };
                    (ty(b.ty).to_owned(), self.var_name(b), c)
                };
                self.rows.push(SourceRow {
                    depth,
                    origins: sites,
                    text: format!("{decl_ty} {decl_name} = {text};{comment}"),
                });
            }
        }
        for &site in &n.padding {
            self.push(depth, site, "// alignment");
        }
        for &(site, op, sp) in &n.frame {
            self.push(depth, site, format!("// {}", op.label(sp)));
        }
        if !n.padding.is_empty() || !n.frame.is_empty() {
            self.rows[start..].sort_by_key(|r| r.origins.iter().map(|s| s.va).max());
        }
    }
    fn body(&mut self, n: &Node, depth: usize) {
        self.body_skipping(n, depth, None);
    }

    /// Materialize a pure condition-only block into `self.inline` without
    /// emitting statements. Returns `(collected_origins, newly_inserted_ids)`
    /// so callers can call `rollback_inline` if a folding cap rejects it.
    pub(super) fn prepare_pure_cond_block(
        &mut self,
        n: &Node,
        cond: Use,
        allow_phis: bool,
    ) -> Option<(Vec<Span>, Vec<usize>)> {
        if !cond::is_pure_cond_block(n, cond, self, allow_phis) {
            return None;
        }
        let mut all_sites = vec![n.end];
        let mut inserted: Vec<usize> = Vec::new();
        for a in &n.body {
            let id = a.output.id;
            if self.plan.dead_absorbed.contains(&id)
                || (self.plan.absorbed.contains(&id) && !self.uses.contains_key(&id))
            {
                for &s in &self.plan.evidence[&id] {
                    all_sites.push(s);
                }
                continue;
            }
            let op = self.plan.exprs[&id];
            let text = expr::render(
                op,
                |v| self.word(v),
                |v| {
                    let raw = self.raw(v);
                    if (op.wide_effect() || op.wide_predicate())
                        && matches!(v, Use::Def(did) if self.bindings[&did].ty == Type::Word32)
                    {
                        wrap_u64_cast(raw)
                    } else {
                        raw
                    }
                },
            );
            let mut sites = self.plan.evidence[&id].clone();
            op.map(|v| {
                if let Use::Def(i) = v
                    && let Some(e) = self.inline.get(&i)
                {
                    sites.extend_from_slice(&e.sites);
                }
            });
            sites.sort_unstable_by_key(|s| s.va);
            sites.dedup();
            all_sites.extend_from_slice(&sites);
            if let std::collections::btree_map::Entry::Vacant(e) = self.inline.entry(id) {
                e.insert(Inline { text, sites });
                inserted.push(id);
            }
        }
        all_sites.sort_unstable_by_key(|s| s.va);
        all_sites.dedup();
        Some((all_sites, inserted))
    }

    pub(super) fn rollback_inline(&mut self, ids: &[usize]) {
        for id in ids {
            self.inline.remove(id);
        }
    }

    /// Transitively check whether `u` depends on any definition ID in `targets`
    /// through `self.inline` / `self.plan.exprs` (with cycle guard).
    pub(super) fn use_refs_any_def(&self, u: Use, targets: &Set<usize>) -> bool {
        let mut stack = vec![u];
        let mut seen = Set::new();
        while let Some(cur) = stack.pop() {
            let Use::Def(id) = cur else {
                continue;
            };
            if targets.contains(&id) {
                return true;
            }
            if !seen.insert(id) {
                continue;
            }
            if self.inline.contains_key(&id)
                && let Some(op) = self.plan.exprs.get(&id)
            {
                op.map(|dep| stack.push(dep));
            }
        }
        false
    }

    pub(super) fn emit_phi_decl_once(&mut self, depth: usize, site: Span, phi: &Phi) {
        if self.declared_phis.insert(phi.output.id) {
            self.push(
                depth,
                site,
                format!("{} {};", ty(phi.output.ty), self.var_name(phi.output)),
            );
        }
    }

    pub(super) fn emit_phi_decl_or_assign(
        &mut self,
        depth: usize,
        site: Span,
        phi: &Phi,
        val: Use,
    ) {
        if self.declared_phis.insert(phi.output.id) {
            self.push(
                depth,
                site,
                format!(
                    "{} {} = {};",
                    ty(phi.output.ty),
                    self.var_name(phi.output),
                    self.phi_value(phi.output, val)
                ),
            );
        } else {
            self.push(
                depth,
                site,
                format!(
                    "{} = {};",
                    self.var_name(phi.output),
                    self.phi_value(phi.output, val)
                ),
            );
        }
    }

    pub(super) fn render_cond_atom(&self, v: Use, negate: bool, allow_equality: bool) -> String {
        if negate
            && let Use::Def(id) = v
            && self.inline.contains_key(&id)
            && let Some(&op) = self.plan.exprs.get(&id)
            && let Some(inverted) = expr::render_negated(
                op,
                allow_equality,
                |u| self.word(u),
                |u| {
                    let raw = self.raw(u);
                    if (op.wide_effect() || op.wide_predicate())
                        && matches!(u, Use::Def(did) if self.bindings[&did].ty == Type::Word32)
                    {
                        wrap_u64_cast(raw)
                    } else {
                        raw
                    }
                },
            )
        {
            return inverted;
        }
        let neg = if negate { "!" } else { "" };
        format!("{neg}{}", self.raw(v))
    }

    pub(super) fn emit_cond(&mut self, depth: usize, cond: &cond::Cond, allow_equality: bool) {
        let mut origins = Vec::new();
        cond.collect_origins(self, &mut origins);
        origins.sort_unstable_by_key(|s| s.va);
        origins.dedup();
        let text = cond.render(self, allow_equality);
        self.rows.push(SourceRow {
            depth,
            origins,
            text: format!("if ({text}) {{"),
        });
    }

    fn ret(&mut self, n: &Node, depth: usize) {
        if let Exit::Return(Some(v)) = n.exit {
            self.rows.push(SourceRow {
                depth,
                origins: self.sites(n.end, v),
                text: format!("return {};", self.raw(v)),
            });
        } else {
            self.push(depth, n.end, "return;  // result unknown");
        }
    }
    fn guard(&mut self, n: &Node, depth: usize, v: Use, negate: bool) {
        self.guard_with_mode(n, depth, v, negate, false);
    }
    fn guard_sese(&mut self, n: &Node, depth: usize, v: Use, negate: bool) {
        self.guard_with_mode(n, depth, v, negate, true);
    }
    fn guard_with_mode(
        &mut self,
        n: &Node,
        depth: usize,
        v: Use,
        negate: bool,
        allow_equality: bool,
    ) {
        let text = self.render_cond_atom(v, negate, allow_equality);
        self.rows.push(SourceRow {
            depth,
            origins: self.sites(n.end, v),
            text: format!("if ({text}) {{"),
        });
    }
    fn control(&mut self, p: &Program) {
        if let Some(rows) = p.case_rows(Some(&|v| self.word(v))) {
            self.rows.extend(rows);
            return;
        }
        if p.call.is_some() {
            let (pairs, tail) = p.nodes.as_chunks::<2>();
            for (call, [caller, leaf]) in p.calls().zip(pairs) {
                self.body(caller, 1);
                self.push(1, call.site, format!("// enter sub_{:x}", call.target));
                self.body(leaf, 1);
                self.push(1, call.leave, format!("// resume at {:#x}", call.resume));
            }
            self.body(&tail[0], 1);
            self.ret(&tail[0], 1);
            return;
        }
        if self.early_returns(p) || self.guard_chain(p) || self.guarded_loop(p).is_some() {
            return;
        }
        if let Some(mut d) = p.diamond() {
            d.copies
                .retain(|(b, _, _)| self.bindings.contains_key(&b.id));
            self.body(d.head, 1);
            for &(b, _, _) in &d.copies {
                self.push(1, d.head.end, format!("{} {};", ty(b.ty), self.var_name(b)));
            }
            self.guard(d.head, 1, d.condition, false);
            for (arm, yes) in [(d.yes, true), (d.no, false)] {
                if !yes {
                    self.push(1, d.head.end, "} else {");
                }
                self.body(arm, 2);
                for &(b, l, r) in &d.copies {
                    self.push(
                        2,
                        arm.end,
                        format!(
                            "{} = {};",
                            self.var_name(b),
                            self.raw(if yes { l } else { r })
                        ),
                    );
                }
                if d.copies.is_empty() {
                    self.push(2, arm.end, "// join");
                }
            }
            self.push(1, d.no.end, "}");
            self.body(d.join, 1);
            self.ret(d.join, 1);
            return;
        }
        if let Some(mut l) = p.loop_plan() {
            l.copies
                .retain(|(b, _, _)| self.bindings.contains_key(&b.id));
            self.body(l.entry, 1);
            let stage = l
                .copies
                .iter()
                .any(|(_, _, v)| l.copies.iter().any(|(b, _, _)| *v == Use::Def(b.id)));
            // Only move a pure, solitary comparison (or a single `u32` mem2reg
            // stack reload immediately feeding a pure comparison) into a pre-test.
            // A header with any other work must still run on the last visit.
            let solitary_pretest = if l.after.is_some()
                && l.body.marker.is_none()
                && l.body.padding.is_empty()
                && l.body.frame.is_empty()
            {
                match l.body.body.as_slice() {
                    [test]
                        if test.output.ty == Type::Bool
                            && l.condition == Use::Def(test.output.id)
                            && !matches!(test.expr, Op::Borrow32(..) | Op::IsZero(..))
                            && optimize::is_pure_op(self.plan.exprs[&test.output.id]) =>
                    {
                        Some((test, None))
                    }
                    [reload, test]
                        if test.output.ty == Type::Bool
                            && l.condition == Use::Def(test.output.id)
                            && optimize::is_pure_op(self.plan.exprs[&test.output.id])
                            && matches!(
                                reload.expr,
                                Op::Reload {
                                    source: Use::Def(_),
                                    base,
                                    offset,
                                    width: crate::semantics::Width::Word,
                                } if base == offset
                            )
                            && self
                                .uses
                                .get(&reload.output.id)
                                .is_some_and(|u| u.as_slice() == [Some(l.body.start)]) =>
                    {
                        let Op::Reload {
                            source: Use::Def(phi_id),
                            ..
                        } = reload.expr
                        else {
                            unreachable!()
                        };
                        Some((test, Some((reload, phi_id))))
                    }
                    _ => None,
                }
            } else {
                None
            };
            // Check canonical counted `for (init; cond; step)` on a solitary pre-test loop:
            // constant-initialized induction phi (register OR `mem2reg` stack local) +
            // ordering comparison + pure self-update step.
            let for_info = if let Some((test, hdr_reload)) = solitary_pretest
                && let Some(after) = l.after
                && !stage
                && after.marker.is_none()
                && after.frame.is_empty()
                && after.padding.is_empty()
                && is_ordering_pred(self.plan.exprs[&test.output.id])
            {
                let test_op = self.plan.exprs[&test.output.id];
                let mut found = None;
                for &(b, init, next) in &l.copies {
                    // Accept both pure register constants and `mem2reg` `StoreImm32` inits.
                    let (init_text, init_origins, init_stack_off) = match init {
                        Use::Def(id) => match self.plan.exprs.get(&id).copied() {
                            Some(Op::Constant32(_) | Op::Constant64(_)) => (
                                self.phi_value(b, init),
                                self.plan.evidence[&id].clone(),
                                None,
                            ),
                            Some(Op::StoreImm32 { offset, value }) if hdr_reload.is_some() => (
                                format!("{value}u"),
                                self.plan.evidence[&id].clone(),
                                Some(offset),
                            ),
                            _ => continue,
                        },
                        Use::Input(_) => continue,
                    };
                    let mut refs_b = false;
                    let reload_id =
                        hdr_reload.and_then(|(r, phi_id)| (phi_id == b.id).then_some(r.output.id));
                    test_op.map(|u| {
                        if u == Use::Def(b.id) || reload_id.is_some_and(|rid| u == Use::Def(rid)) {
                            refs_b = true;
                        }
                    });
                    if !refs_b {
                        continue;
                    }
                    let Use::Def(step_id) = next else {
                        continue;
                    };
                    if !after.body.iter().any(|a| a.output.id == step_id) {
                        continue;
                    }
                    let step_op = self.plan.exprs[&step_id];
                    let is_matching_stack_step = matches!(
                        step_op,
                        Op::StackRmwImm32 { offset, .. } if init_stack_off == Some(offset)
                    );
                    if init_stack_off.is_some() && !is_matching_stack_step {
                        continue;
                    }
                    if !is_matching_stack_step && !optimize::is_pure_op(step_op) {
                        continue;
                    }
                    // Ensure `step_id` has no other uses inside `after` or `body` or `tail`.
                    if self.uses.get(&step_id).is_some_and(|u| u.len() > 1) {
                        continue;
                    }
                    let mut loop_defs: Set<usize> =
                        after.body.iter().map(|a| a.output.id).collect();
                    loop_defs.extend(l.body.body.iter().map(|a| a.output.id));
                    if let Some(bf) = l.before {
                        loop_defs.extend(bf.body.iter().map(|a| a.output.id));
                    }
                    let hdr_phi_ids: Set<usize> = l.copies.iter().map(|(cb, _, _)| cb.id).collect();
                    if !step_rhs_is_loop_invariant(step_op, b.id, &loop_defs, &hdr_phi_ids) {
                        continue;
                    }
                    if let Some((assign_op, rhs)) =
                        fmt_step_rhs(step_op, b.id, |u| self.word(u), |u| self.raw(u))
                    {
                        let used_in_tail = match l.tail.exit {
                            Exit::Return(Some(u)) => u == Use::Def(b.id),
                            _ => false,
                        } || l.tail.body.iter().any(|a| {
                            let mut hit = false;
                            self.plan.exprs[&a.output.id].map(|u| {
                                if u == Use::Def(b.id) {
                                    hit = true;
                                }
                            });
                            hit
                        });
                        let mut extra_origins = self.plan.evidence[&step_id].clone();
                        extra_origins.extend(init_origins);
                        if let Some((r, _)) = hdr_reload {
                            extra_origins.extend_from_slice(&self.plan.evidence[&r.output.id]);
                        }
                        found = Some((
                            b,
                            init_text,
                            assign_op,
                            rhs,
                            step_id,
                            extra_origins,
                            used_in_tail,
                        ));
                        break;
                    }
                }
                found
            } else {
                None
            };

            if let Some((ind, init_text, assign_op, rhs, step_id, extra_origins, used_in_tail)) =
                for_info
                && let Some((test, hdr_reload)) = solitary_pretest
            {
                let ind_name = self.var_name(ind);
                for &(b, b_init, _) in &l.copies {
                    if b.id == ind.id && !used_in_tail {
                        continue;
                    }
                    self.push(
                        1,
                        l.entry.end,
                        format!(
                            "{} {} = {};",
                            ty(b.ty),
                            self.var_name(b),
                            self.phi_value(b, b_init)
                        ),
                    );
                }
                let pred_op = self.plan.exprs[&test.output.id];
                let reload_id =
                    hdr_reload.and_then(|(r, phi_id)| (phi_id == ind.id).then_some(r.output.id));
                let fmt_w = |v: Use| {
                    if reload_id.is_some_and(|rid| v == Use::Def(rid)) {
                        ind_name.clone()
                    } else {
                        self.word(v)
                    }
                };
                let fmt_r = |v: Use| {
                    if reload_id.is_some_and(|rid| v == Use::Def(rid)) {
                        ind_name.clone()
                    } else {
                        self.raw(v)
                    }
                };
                let cond_text = if l.exit_on_true {
                    expr::render_negated(pred_op, true, fmt_w, fmt_r)
                        .unwrap_or_else(|| format!("!{}", expr::render(pred_op, fmt_w, fmt_r)))
                } else {
                    expr::render(pred_op, fmt_w, fmt_r)
                };
                let init_part = if used_in_tail {
                    format!("{ind_name} = {init_text}")
                } else {
                    format!("{} {ind_name} = {init_text}", ty(ind.ty))
                };
                let back = l.after.unwrap_or(l.body).end;
                let mut origins = vec![l.body.end, test.source, l.entry.end, back];
                origins.extend(extra_origins);
                origins.sort_unstable_by_key(|s| s.va);
                origins.dedup();
                self.rows.push(SourceRow {
                    depth: 1,
                    origins,
                    text: format!(
                        "for ({init_part}; {cond_text}; {ind_name} {assign_op} {rhs}) {{"
                    ),
                });
                if let Some(n) = l.after {
                    self.body_skipping(n, 2, Some(step_id));
                }
                for &(b, _, v) in &l.copies {
                    if b.id == ind.id {
                        continue;
                    }
                    self.push(
                        2,
                        back,
                        format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                    );
                }
                self.push(1, back, "}");
                self.body(l.tail, 1);
                self.ret(l.tail, 1);
                return;
            }

            for &(b, init, _) in &l.copies {
                self.push(
                    1,
                    l.entry.end,
                    format!(
                        "{} {} = {};",
                        ty(b.ty),
                        self.var_name(b),
                        self.phi_value(b, init)
                    ),
                );
            }
            // Post-test loop (`do { ... } while (cond);`) when there is no `after`
            // block and `tail` is an empty return block.
            let can_do_while = l.after.is_none()
                && l.tail.body.is_empty()
                && l.tail.marker.is_none()
                && l.tail.padding.is_empty()
                && l.tail.frame.is_empty()
                && !stage;
            if can_do_while {
                let back = l.body.end;
                let phi_ids: Set<usize> = l.copies.iter().map(|(b, _, _)| b.id).collect();
                let mut body_defs: Set<usize> = l.body.body.iter().map(|a| a.output.id).collect();
                if let Some(n) = l.before {
                    body_defs.extend(n.body.iter().map(|a| a.output.id));
                }
                let saved_rows_len = self.rows.len();
                let mut body_rows = Vec::new();
                std::mem::swap(&mut self.rows, &mut body_rows);
                if let Some(n) = l.before {
                    self.body(n, 2);
                    self.push(2, n.end, "// fall through");
                }
                self.body(l.body, 2);
                std::mem::swap(&mut self.rows, &mut body_rows);
                let _ = saved_rows_len;
                let cond_refs_phi = self.use_refs_any_def(l.condition, &phi_ids);
                let cond_refs_local = matches!(l.condition, Use::Def(cid) if !self.inline.contains_key(&cid) && body_defs.contains(&cid));
                let cond_text = self.render_cond_atom(l.condition, l.exit_on_true, true);
                let needs_hoisted_cond = cond_refs_phi || cond_refs_local;
                let cond_var = format!("loop_cond{}", l.body.start);
                if needs_hoisted_cond {
                    self.push(1, l.entry.end, format!("bool {cond_var};"));
                }
                self.push(1, l.entry.end, "do {");
                self.rows.extend(body_rows);
                if needs_hoisted_cond {
                    self.rows.push(SourceRow {
                        depth: 2,
                        origins: self.sites(back, l.condition),
                        text: format!("{cond_var} = {cond_text};"),
                    });
                    for &(b, _, v) in &l.copies {
                        self.push(
                            2,
                            back,
                            format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                        );
                    }
                    self.push(1, back, format!("}} while ({cond_var});"));
                } else {
                    for &(b, _, v) in &l.copies {
                        self.push(
                            2,
                            back,
                            format!("{} = {};", self.var_name(b), self.phi_value(b, v)),
                        );
                    }
                    let mut origins = self.sites(back, l.condition);
                    origins.sort_unstable_by_key(|s| s.va);
                    origins.dedup();
                    self.rows.push(SourceRow {
                        depth: 1,
                        origins,
                        text: format!("}} while ({cond_text});"),
                    });
                }
                self.ret(l.tail, 1);
                return;
            }
            let pretest = if let Some((test, None)) = solitary_pretest {
                let predicate = self.plan.exprs[&test.output.id];
                let cond_text = if l.exit_on_true {
                    expr::render_negated(predicate, true, |v| self.word(v), |v| self.raw(v))
                        .unwrap_or_else(|| {
                            format!(
                                "!{}",
                                expr::render(predicate, |v| self.word(v), |v| self.raw(v))
                            )
                        })
                } else {
                    expr::render(predicate, |v| self.word(v), |v| self.raw(v))
                };
                self.rows.push(SourceRow {
                    depth: 1,
                    origins: vec![l.body.end, test.source, l.entry.end],
                    text: format!("while ({cond_text}) {{"),
                });
                true
            } else {
                self.push(1, l.entry.end, "for (;;) {");
                false
            };
            if let Some(n) = l.before {
                self.body(n, 2);
                self.push(2, n.end, "// fall through");
            }
            if !pretest {
                self.body(l.body, 2);
                self.guard(l.body, 2, l.condition, !l.exit_on_true);
                self.body(l.tail, 3);
                self.ret(l.tail, 3);
                self.push(2, l.body.end, "}");
            }
            if let Some(n) = l.after {
                self.body(n, 2);
            }
            let back = l.after.unwrap_or(l.body).end;
            // Direct assignments are safe if every RHS has its own SSA
            // temporary. Otherwise stage the parallel copy before any write.
            for &(b, _, v) in &l.copies {
                let name = if stage {
                    format!("{} next{}", ty(b.ty), b.id)
                } else {
                    self.var_name(b)
                };
                self.push(2, back, format!("{name} = {};", self.phi_value(b, v)));
            }
            if stage {
                for &(b, _, _) in &l.copies {
                    self.push(2, back, format!("{} = next{};", self.var_name(b), b.id));
                }
            }
            self.push(1, back, "}");
            if pretest {
                self.body(l.tail, 1);
                self.ret(l.tail, 1);
            }
            return;
        }
        if self.structured_sese(p) {
            return;
        }
        self.explicit(p);
    }
    fn explicit(&mut self, p: &Program) {
        // General reducible graphs retain explicit labels and simultaneous
        // predecessor-indexed phi functions instead of guessed nesting.
        for n in &p.nodes {
            if p.nodes.len() > 1 {
                self.push(0, first(n), format!("block_{:x}:", n.start));
            }
            for phi in &n.phis {
                let b = phi.output;
                if !self.bindings.contains_key(&b.id) {
                    continue;
                }
                let arms = phi
                    .incoming
                    .iter()
                    .map(|(from, v)| format!("block_{from:x}: {}", self.raw(*v)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let origins = p
                    .nodes
                    .iter()
                    .filter(|pred| phi.incoming.contains_key(&pred.start))
                    .map(|pred| pred.end)
                    .collect();
                self.rows.push(SourceRow {
                    depth: 1,
                    origins,
                    text: format!("{} {} = phi({arms});", ty(b.ty), self.var_name(b)),
                });
            }
            self.body(n, 1);
            match &n.exit {
                Exit::Return(_) => self.ret(n, 1),
                Exit::NoReturn => self.push(1, n.end, "/* noreturn */"),
                Exit::Trap => self.push(1, n.end, "trap();"),
                Exit::Next(to) => self.push(1, n.end, format!("goto block_{to:x};")),
                Exit::If { condition, yes, no } => {
                    self.guard(n, 1, *condition, false);
                    self.push(2, n.end, format!("goto block_{yes:x};"));
                    self.push(1, n.end, "}");
                    self.push(1, n.end, format!("goto block_{no:x};"));
                }
                Exit::Switch {
                    selector,
                    default,
                    cases,
                    source,
                    ..
                } => {
                    let sel = self.word(*selector);
                    self.push(1, *source, format!("switch ({sel}) {{"));
                    for &(val, target) in cases {
                        self.push(2, *source, format!("case {val}: goto block_{target:x};"));
                    }
                    self.push(2, *source, format!("default: goto block_{default:x};"));
                    self.push(1, *source, "}");
                }
            }
        }
    }
}

fn first(n: &Node) -> Span {
    n.marker
        .into_iter()
        .chain(n.frame.first().map(|(s, _, _)| *s))
        .chain(n.padding.first().copied())
        .chain(n.body.first().map(|a| a.source))
        .min_by_key(|s| s.va)
        .unwrap_or(n.end)
}

impl Program {
    pub fn c_like_loop_kind(&self) -> Option<&'static str> {
        let kind = self.loop_kind()?;
        if self.nodes.len() == 4 && paths::guarded(self).is_some() {
            return Some("Guarded post-test loop");
        }
        Some(kind)
    }

    /// Render C-like pseudocode with source spans. Register arguments assume
    /// the selected platform ABI. Intrinsics are symbolic, never executed.
    pub fn c_like(&self, pe: bool) -> Result<Vec<SourceRow>> {
        self.c_like_with_overlay(pe, &AnalystOverlay::default())
    }

    /// Render C-like pseudocode applying a display-only `AnalystOverlay`
    /// (project function labels and R4.16 type decisions) without modifying SSA.
    pub fn c_like_with_overlay(
        &self,
        pe: bool,
        overlay: &AnalystOverlay,
    ) -> Result<Vec<SourceRow>> {
        let (rows, _) = self.c_like_with_metrics(pe, overlay)?;
        Ok(rows)
    }

    /// Render C-like pseudocode together with pass-level optimization metrics.
    pub fn c_like_with_metrics(
        &self,
        pe: bool,
        overlay: &AnalystOverlay,
    ) -> Result<(Vec<SourceRow>, OptimizeMetrics)> {
        self.validate()?;
        let mut view = View::new(self, pe, overlay.clone());
        let metrics = view.plan.metrics;
        view.push(0, first(&self.nodes[0]), view.signature(self));
        view.control(self);
        view.push(0, self.nodes.last().unwrap().end, "}");
        Ok((view.rows, metrics))
    }
}
