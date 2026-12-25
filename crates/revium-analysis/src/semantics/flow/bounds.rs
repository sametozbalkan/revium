//! Local width, memory range and exception checks for the joined program.
use super::*;

impl Program {
    pub(super) fn validate_bounded_reads_and_division(&self) -> Result<()> {
        for n in &self.nodes {
            for (pos, a) in n.body.iter().enumerate() {
                let before = |v| {
                    n.body[..pos]
                        .iter()
                        .find(|item| Use::Def(item.output.id) == v)
                };
                if a.expr.wide_effect() || a.expr.wide_predicate() {
                    // Only a full word write clears the upper half. Do not
                    // widen a partial write or a join with ambiguous ancestry.
                    let mut complete = true;
                    a.expr.map(|v| {
                        if let Use::Def(id) = v {
                            let is_phi = self
                                .nodes
                                .iter()
                                .flat_map(|b| &b.phis)
                                .any(|p| p.output.id == id);
                            if !is_phi {
                                let writer = self
                                    .nodes
                                    .iter()
                                    .flat_map(|b| &b.body)
                                    .find(|op| op.output.id == id);
                                complete &= writer.is_some_and(|op| {
                                    !matches!(op.expr, Op::ByteLogic32(..) | Op::InsertLow(..))
                                });
                            }
                        }
                    });
                    ensure!(complete, "unknown upper bits in wide operand");
                }
                match a.expr {
                    Op::WriteField64 { offset, .. } => {
                        ensure!(offset <= 65_528, "unproven wide field store");
                    }
                    Op::Field64 { offset, .. } => ensure!(offset <= 65_528, "invalid qword extent"),
                    Op::Product64(x, y) => {
                        for v in [x, y] {
                            let input =
                                before(v).context("wide product requires a local word write")?;
                            // Partial register writes preserve the previous upper half.
                            ensure!(
                                input.output.ty == Type::Word32
                                    && !matches!(
                                        input.expr,
                                        Op::ByteLogic32(..) | Op::InsertLow(..)
                                    ),
                                "unknown upper bits in product"
                            );
                        }
                    }
                    Op::CopyWide(source) => {
                        let source = before(source).context("missing local wide product")?;
                        ensure!(
                            a.output.slot != Slot(4)
                                && source.output.ty == Type::Wide64
                                && matches!(source.expr, Op::Product64(..)),
                            "unproven wide copy"
                        );
                    }
                    Op::TableByte {
                        base, index, span, ..
                    } => {
                        ensure!(
                            self.nodes.len() == 1
                                && span.len == 4
                                && matches!(before(base).map(|a| a.expr),Some(Op::Address64(va)) if va==span.va)
                                && matches!(
                                    before(index).map(|a| a.expr),
                                    Some(Op::AndImmediate(_, 0..=3))
                                ),
                            "unproven byte table bounds"
                        );
                    }
                    Op::TableByte16 {
                        base, index, span, ..
                    } => {
                        let base = before(base).context("missing byte table16 base")?;
                        let index = before(index).context("missing byte table16 index")?;
                        ensure!(
                            self.nodes.len() == 1
                                && span.len == 16
                                && span.va.checked_add(16).is_some()
                                && span.file.checked_add(16).is_some()
                                && base.output.ty == Type::Address64
                                && matches!(base.expr, Op::Address64(va) if va == span.va)
                                && ((index.output.ty == Type::Word32
                                    && matches!(index.expr, Op::AndImmediate(_, 15)))
                                    || (index.output.ty == Type::Wide64
                                        && matches!(index.expr, Op::AndImm64(_, 15)))),
                            "unproven byte table16 bounds"
                        );
                    }
                    Op::TableWord4 {
                        base,
                        index,
                        span,
                        add,
                        ..
                    } => {
                        let base = before(base).context("missing word table4 base")?;
                        let index = before(index).context("missing word table4 index")?;
                        ensure!(
                            self.nodes.len() == 1
                                && span.len == 16
                                && span.va.checked_add(16).is_some()
                                && span.file.checked_add(16).is_some()
                                && base.output.ty == Type::Address64
                                && matches!(base.expr, Op::Address64(va) if va == span.va)
                                && ((index.output.ty == Type::Word32
                                    && matches!(index.expr, Op::AndImmediate(_, 0..=3)))
                                    || (index.output.ty == Type::Wide64
                                        && matches!(index.expr, Op::AndImm64(_, 0..=3)))),
                            "unproven word table4 bounds"
                        );
                        if let Some(add) = add {
                            let prior = before(add).context("missing prior word table4 result")?;
                            ensure!(
                                prior.output.slot == a.output.slot
                                    && prior.output.ty == Type::Word32
                                    && matches!(prior.expr, Op::TableWord4 { .. }),
                                "unproven word table4 addend"
                            );
                        }
                    }
                    Op::TableWord {
                        base,
                        index,
                        span,
                        add,
                        ..
                    } => {
                        let base = before(base).context("missing word table base")?;
                        let index = before(index).context("missing word table index")?;
                        ensure!(
                            self.nodes.len() == 1
                                && span.len == 64
                                && span.va.checked_add(64).is_some()
                                && span.file.checked_add(64).is_some()
                                && base.output.ty == Type::Address64
                                && matches!(base.expr, Op::Address64(va) if va == span.va)
                                && index.output.ty == Type::Word32
                                && matches!(index.expr, Op::AndImmediate(_, 0..=15)),
                            "unproven word table bounds"
                        );
                        if let Some(add) = add {
                            let prior = before(add).context("missing prior word table result")?;
                            ensure!(
                                prior.output.slot == a.output.slot
                                    && prior.output.ty == Type::Word32
                                    && matches!(prior.expr, Op::TableWord { .. }),
                                "unproven word table addend"
                            );
                        }
                    }
                    Op::Quotient32(_, high, divisor) => {
                        // With EDX zero, every quotient by a nonzero word fits EAX.
                        let high = before(high).context("missing high dividend")?;
                        let cleared = matches!(high.expr, Op::Constant32(0))
                            || matches!(high.expr,Op::Xor32(x,y) if x==y);
                        ensure!(
                            a.output.slot == Slot(0) && high.output.slot == Slot(2) && cleared,
                            "unproven dividend width"
                        );
                        let head = &self.nodes[0];
                        let Exit::If { condition, yes, no } = head.exit else {
                            bail!("division requires a nonzero guard")
                        };
                        ensure!(no==n.start && yes!=no && head.body.iter().any(|g|
                            Use::Def(g.output.id)==condition &&
                            matches!(g.expr,Op::Test32(x,y) if x==divisor && y==divisor)),
                            "divisor differs from nonzero guard");
                        // Restrict division to a single forward arm. The guard must
                        // be its sole parent. EDX is clobbered on this path.
                        ensure!(
                            self.nodes.len() == 3
                                && self.nodes.iter().any(|tail| tail.start == yes
                                    && matches!(tail.exit, Exit::Return(_)))
                                && (matches!(n.exit, Exit::Return(_)) || n.exit == Exit::Next(yes)),
                            "unsupported division continuation"
                        );
                        // Only the adjacent scaled remainder can restore EDX
                        // within this arm. The shared tail still rejects merges.
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}
