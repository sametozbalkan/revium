//! Translate a bounded, owned arithmetic example into inspectable value flow.
//! Each block starts with fresh inputs. No values cross an unknown effect.
mod display;
mod ir;
use crate::{
    Image,
    structure::{Line, Structure},
};
use anyhow::{Result, ensure};
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Register};
pub use ir::{Op, Slot, Span, Step, Stop, Trace, Value};
use revium_core::{Backing, FileOffset, Resolution, Va};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub graph: Structure,
    pub traces: BTreeMap<u64, Trace>,
}

impl Report {
    /// Check the result against the immutable bytes after the worker round trip.
    pub fn verify_sources(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.traces.len() == self.graph.blocks.len(),
            "block count mismatch"
        );
        for block in &self.graph.blocks {
            ensure!(block.start <= block.last, "inverted block");
            let Some(trace) = self.traces.get(&block.start) else {
                anyhow::bail!("missing trace")
            };
            ensure!(trace.valid(), "invalid value flow");
            let mut lines = self.graph.lines.range(block.start..=block.last);
            for step in &trace.steps {
                let Some((&va, line)) = lines.next() else {
                    anyhow::bail!("missing source instruction")
                };
                ensure!(
                    step.source.va == va
                        && step.source.file == line.file
                        && step.source.slice(bytes) == Some(line.bytes.as_slice()),
                    "instruction evidence mismatch"
                );
                if let Op::ReadLe32 { span, bytes: word } = step.raw {
                    ensure!(
                        span.slice(bytes) == Some(word.as_slice()),
                        "data evidence mismatch"
                    );
                }
            }
            ensure!(lines.count() == trace.skipped, "missing instruction count");
        }
        Ok(())
    }

    pub fn covered(&self) -> usize {
        self.traces
            .values()
            .flat_map(|t| &t.steps)
            .filter(|s| !matches!(s.raw, Op::Opaque(_)))
            .count()
    }
}

impl Image<'_> {
    pub fn explain(&self, seed: Option<Va>) -> Result<Report> {
        let graph = self.structure(seed)?;
        let mut traces = BTreeMap::new();
        // Conflicting starts invalidate both interpretations, even across blocks.
        let mut ambiguous = std::collections::BTreeSet::new();
        let mut previous: Option<&Line> = None;
        for line in graph.lines.values() {
            if let Some(other) = previous
                && line.va < other.va + other.bytes.len() as u64
            {
                ambiguous.extend([line.va, other.va]);
                if other.va + other.bytes.len() as u64 > line.va + line.bytes.len() as u64 {
                    continue;
                }
            }
            previous = Some(line);
        }
        for b in &graph.blocks {
            let mut trace = Trace::default();
            let mut last = [None; 16];
            for (_, line) in graph.lines.range(b.start..=b.last) {
                if trace.steps.last().is_some_and(|s| s.raw.ends_region()) {
                    trace.skipped += 1;
                    continue;
                }
                let source = Span {
                    va: line.va,
                    file: line.file,
                    len: line.bytes.len() as u8,
                };
                let ins = Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
                ensure!(
                    !ins.is_invalid() && ins.len() == line.bytes.len(),
                    "source width mismatch"
                );
                let (destination, raw) = if ambiguous.contains(&line.va) {
                    (None, Op::Opaque(Stop::AmbiguousCode))
                } else {
                    self.lift(&ins)
                };
                let ssa = raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r)));
                let definition = destination.map(|slot| {
                    let i = trace.steps.len();
                    last[slot.0 as usize] = Some(Value::Definition(i));
                    i
                });
                trace.steps.push(Step {
                    source,
                    destination,
                    raw,
                    ssa,
                    definition,
                });
            }
            ensure!(trace.valid(), "invalid block-local value flow");
            traces.insert(b.start, trace);
        }
        Ok(Report { graph, traces })
    }

    fn lift(&self, ins: &Instruction) -> (Option<Slot>, Op<Slot>) {
        use Code::*;
        use Op::*;
        if ins.has_lock_prefix()
            || ins.has_segment_prefix()
            || ins.has_rep_prefix()
            || ins.has_repne_prefix()
        {
            return (None, Opaque(Stop::Prefix));
        }
        let dst = ins.op0_register();
        let src = ins.op1_register();
        let reg = |r: Register| Slot(r.number() as u8);
        let rip = ins.memory_base() == Register::RIP;
        let op = match ins.code() {
            Retnq => return (None, Return),
            Jmp_rel8_64 | Jmp_rel32_64 => return (None, Jump(ins.near_branch_target())),
            Lea_r64_m if rip && dst.is_gpr64() => Address64(ins.ip_rel_memory_address()),
            Mov_r32_imm32 if dst.is_gpr32() => Constant32(ins.immediate32()),
            Mov_r32_rm32 if dst.is_gpr32() && rip => {
                let va = ins.ip_rel_memory_address();
                let Some((span, bytes)) = self.word_at(va) else {
                    return (None, Opaque(Stop::MissingBytes));
                };
                ReadLe32 { span, bytes }
            }
            _ if !(dst.is_gpr32() && src.is_gpr32()) => return (None, Opaque(Stop::Unsupported)),
            Mov_rm32_r32 | Mov_r32_rm32 => Copy32(reg(src)),
            Add_rm32_r32 | Add_r32_rm32 => Add32(reg(dst), reg(src)),
            Sub_rm32_r32 | Sub_r32_rm32 => Sub32(reg(dst), reg(src)),
            Xor_rm32_r32 | Xor_r32_rm32 => Xor32(reg(dst), reg(src)),
            _ => return (None, Opaque(Stop::Unsupported)),
        };
        (Some(reg(dst)), op)
    }

    fn word_at(&self, va: u64) -> Option<(Span, [u8; 4])> {
        let Resolution::Unique(Backing::File(file)) = self.backing(Va(va)) else {
            return None;
        };
        for i in 1..4 {
            if self.backing(Va(va.checked_add(i)?))
                != Resolution::Unique(Backing::File(FileOffset(file.0 + i)))
            {
                return None;
            }
        }
        let bytes = *self.bytes.get(file.0 as usize..)?.first_chunk()?;
        Some((
            Span {
                va,
                file: file.0,
                len: 4,
            },
            bytes,
        ))
    }
}

#[cfg(test)]
mod tests;
