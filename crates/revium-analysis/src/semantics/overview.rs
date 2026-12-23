//! Call-site evidence derived from the checked report. No callee execution.
use super::*;
use crate::structure::{Kind, Structure};
use iced_x86::{InstructionInfoFactory, OpAccess};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RegisterUse {
    pub register: &'static str,
    pub argument_position: Option<usize>,
    pub first_read: u64,
    pub producer: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CallSite {
    pub site: u64,
    pub target: Option<u64>,
    pub resume: Option<u64>,
    pub status: String,
    /// True only for a call in a closed, validated SSA region.
    pub verified: bool,
    /// Nearby register observations. These do not prove a call signature.
    pub setup: Vec<RegisterWrite>,
    pub resume_read: Option<u64>,
    pub inputs: Vec<RegisterUse>,
    pub arguments: Vec<String>,
    pub result: Option<String>,
    pub return_site: Option<u64>,
    pub result_writer: Option<u64>,
    /// Observed integer register writes. No claims about flags or external code.
    pub clobbers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RegisterWrite {
    pub register: &'static str,
    pub position: usize,
    pub site: u64,
}

fn argument(slot: Slot, pe: bool) -> Option<usize> {
    let order: &[u8] = if pe {
        &[1, 2, 8, 9]
    } else {
        &[7, 6, 2, 1, 8, 9]
    };
    order.iter().position(|&n| n == slot.0).map(|i| i + 1)
}

type Writers = [Option<u64>; 16];

fn writes(trace: &Trace, writers: &mut Writers) {
    for s in &trace.steps {
        if let Some(Slot(r @ 0..=15)) = s.destination {
            writers[r as usize] = Some(s.source.va);
        }
    }
}

impl CallSite {
    fn prove(&mut self, call: &Call, trace: &Trace, prior: &Writers, pe: bool) {
        let mut seen = [false; 16];
        let mut written = [None; 16];
        for step in &trace.steps {
            // A self-xor is a zero idiom, not a read of the incoming register.
            if !matches!(step.raw,Op::Xor32(a,b) if a==b) {
                step.raw.map(|s| {
                    let i = usize::from(s.0);
                    if i >= 16 || seen[i] || written[i].is_some() {
                        return;
                    }
                    seen[i] = true;
                    let name = display::slot(s);
                    let position = argument(s, pe);
                    let label = position.map_or_else(|| "live-in".to_owned(), |n| format!("#{n}"));
                    let origin = prior[i].map_or_else(|| "entry".to_owned(), |a| format!("{a:#x}"));
                    self.arguments.push(format!(
                        "{label} {name} from {origin} at {:#x}",
                        step.source.va
                    ));
                    self.inputs.push(RegisterUse {
                        register: name,
                        argument_position: position,
                        first_read: step.source.va,
                        producer: prior[i],
                    });
                });
            }
            if let Some(Slot(r @ 0..=15)) = step.destination {
                written[r as usize] = Some(step.source.va);
            }
        }
        for (i, va) in written.iter().enumerate() {
            if va.is_some() {
                self.clobbers.push(display::slot(Slot(i as u8)).to_owned());
            }
        }
        self.return_site = Some(call.leave.va);
        self.result_writer = written[0];
        let result_reg = if trace
            .steps
            .iter()
            .rev()
            .find(|s| s.destination == Some(Slot(0)))
            .is_some_and(|s| {
                s.raw.wide_effect()
                    || matches!(
                        s.raw,
                        Op::Product64(..) | Op::CopyWide(..) | Op::Address64(_)
                    )
            }) {
            "rax"
        } else {
            "eax"
        };
        self.result =
            written[0].map(|va| format!("{result_reg} from {va:#x} via {:#x}", call.leave.va));
        self.verified = true;
        self.status = "Verified register flow".into();
    }
}

/// Includes unresolved and indirect calls. Sort by site, independent of graph discovery order.
/// The caller supplies the ABI assumption, as with Program::input_hints.
pub fn call_sites(
    graph: &Structure,
    traces: &BTreeMap<u64, Trace>,
    flow: &Flow,
    pe: bool,
) -> Vec<CallSite> {
    let mut sites = BTreeMap::new();
    for edge in graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        let site = edge.from;
        let target = edge.to;
        let resume = graph
            .outgoing(site)
            .find(|e| e.kind == Kind::Next)
            .and_then(|e| e.to);
        let status = if target.is_none() {
            "Indirect call"
        } else if resume.is_none_or(|va| !graph.lines.contains_key(&va)) {
            "Missing continuation"
        } else if target.is_some_and(|va| {
            graph
                .lines
                .get(&site)
                .is_some_and(|l| l.owners.contains(&va))
        }) {
            "Recursive call"
        } else if graph.local_only {
            "Callee not expanded"
        } else if graph.unresolved(edge) {
            "Missing target"
        } else {
            "Unproven call effects"
        };
        sites.insert(
            site,
            CallSite {
                site,
                target,
                resume,
                status: status.into(),
                verified: false,
                setup: vec![],
                resume_read: None,
                arguments: vec![],
                inputs: vec![],
                clobbers: vec![],
                result: None,
                return_site: None,
                result_writer: None,
            },
        );
    }
    if !sites.is_empty() {
        observe_boundaries(graph, &mut sites, pe);
    }
    if let Flow::Ready(program) = flow {
        let mut prior = [None; 16];
        let mut next = graph.root;
        for call in program.calls() {
            let (Some(caller), Some(leaf), Some(row)) = (
                traces.get(&next),
                traces.get(&call.target),
                sites.get_mut(&call.site.va),
            ) else {
                break;
            };
            if row.target != Some(call.target) || row.resume != Some(call.resume) {
                break;
            }
            writes(caller, &mut prior);
            row.prove(call, leaf, &prior, pe);
            writes(leaf, &mut prior);
            next = call.resume;
        }
    }
    sites.into_values().collect()
}

// Keep observations local to the blocks touching a call. No register state
// passes through a callee here. Only closed SSA can supply that evidence.
fn observe_boundaries(graph: &Structure, sites: &mut BTreeMap<u64, CallSite>, pe: bool) {
    let mut factory = InstructionInfoFactory::new();
    let mut resumes = BTreeMap::new();
    for row in sites.values() {
        if let Some(resume) = row.resume {
            resumes.insert(resume, row.site);
        }
    }
    for block in &graph.blocks {
        if block.owners.len() != 1 {
            continue;
        }
        let mut after = resumes.get(&block.start).copied();
        let before = sites.contains_key(&block.last);
        if !before && after.is_none() {
            continue;
        }
        let mut latest = BTreeMap::new();
        for (&va, line) in graph.lines.range(block.start..=block.last) {
            if before && va == block.last {
                break;
            }
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            if ins.is_invalid() || ins.len() != line.bytes.len() {
                break;
            }
            let mut reads_result = false;
            let mut touches_result = false;
            for usage in factory.info(&ins).used_registers() {
                let reg = usage.register();
                let full = reg.full_register();
                if !full.is_gpr64() {
                    continue;
                }
                let slot = Slot(full.number() as u8);
                let access = usage.access();
                if slot == Slot(0) {
                    touches_result = true;
                    reads_result |= matches!(access, OpAccess::Read | OpAccess::ReadWrite)
                        && (reg.is_gpr32() || reg.is_gpr64());
                }
                if before && let Some(pos) = argument(slot, pe) {
                    match access {
                        OpAccess::Write | OpAccess::ReadWrite
                            if reg.is_gpr32() || reg.is_gpr64() =>
                        {
                            latest.insert(
                                pos,
                                RegisterWrite {
                                    register: display::slot(slot),
                                    position: pos,
                                    site: va,
                                },
                            );
                        }
                        OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite => {
                            latest.remove(&pos);
                        }
                        _ => {}
                    }
                }
            }
            if touches_result
                && let Some(site) = after.take()
                && reads_result
            {
                sites.get_mut(&site).unwrap().resume_read = Some(va);
            }
            if !before && after.is_none() {
                break;
            }
        }
        if let Some(call) = sites.get_mut(&block.last) {
            call.setup = latest.into_values().collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantics::support::preview::{arithmetic, relay};
    fn rows(bytes: &[u8], local: bool) -> Vec<CallSite> {
        let image = Image::parse(bytes).unwrap();
        let report = if local {
            image.explain_local(None)
        } else {
            image.explain(None)
        }
        .unwrap();
        report.verify_sources(bytes).unwrap();
        call_sites(
            &report.graph,
            &report.traces,
            &report.flow,
            bytes.starts_with(b"MZ"),
        )
    }

    #[test]
    fn relay_records_observed_register_origins_without_assuming_an_abi_result() {
        for pe in [false, true] {
            let bytes = relay(pe);
            let sites = rows(&bytes, false);
            assert_eq!(sites.len(), 2);
            let root = sites[0].site;
            assert_eq!(sites[0].inputs[0].register, if pe { "rcx" } else { "rdi" });
            assert_eq!(sites[0].inputs[0].argument_position, Some(1));
            assert_eq!(sites[1].inputs[0].producer, sites[0].result_writer);
            assert_eq!(sites[1].inputs[0].producer, Some(root + 16));
            assert_eq!(sites[1].inputs[0].argument_position, None);
            assert_eq!(sites[1].inputs[1].argument_position, Some(2));
            assert_eq!(sites[1].resume_read, Some(root + 10));
            assert_eq!(sites[1].clobbers, ["rax"]);
            let local = rows(&bytes, true);
            assert_eq!(local.len(), 2);
            for (site, full) in local.iter().zip(sites) {
                assert!(
                    full.verified
                        && !site.verified
                        && site.inputs.is_empty()
                        && site.result.is_none()
                );
                assert_eq!(site.resume, full.resume);
                assert_eq!(site.target, full.target);
            }
        }
    }

    #[test]
    fn local_observations_do_not_promote_unknown_calls_or_skip_writes() {
        // mov edi,esi, call rbx, test eax,eax, ret
        let indirect = rows(
            &arithmetic(false, &[0x89, 0xf7, 0xff, 0xd3, 0x85, 0xc0, 0xc3]),
            true,
        );
        let call = &indirect[0];
        assert_eq!(call.target, None);
        assert!(!call.verified && call.result.is_none() && call.arguments.is_empty());
        assert_eq!(call.setup[0].site, call.site - 2);
        assert_eq!(call.setup[0].position, 1);
        assert_eq!(call.resume_read, call.resume);
        // A partial write cancels the candidate. Zeroing eax is not a use of a result.
        let b = arithmetic(
            false,
            &[0x89, 0xf7, 0x40, 0xb7, 1, 0xff, 0xd3, 0x31, 0xc0, 0xc3],
        );
        let next = rows(&b, true);
        assert!(next[0].setup.is_empty() && next[0].resume_read.is_none());
        // No reaching argument claim across a branch.
        let b = arithmetic(false, &[0x89, 0xf7, 0xeb, 0, 0xff, 0xd3, 0xc3]);
        assert!(rows(&b, true)[0].setup.is_empty());
    }

    #[test]
    fn verified_call_sites_reject_stale_or_remapped_instructions() {
        let bytes = relay(false);
        let mut report = Image::parse(&bytes).unwrap().explain(None).unwrap();
        let root = report.graph.root;
        report.graph.lines.get_mut(&root).unwrap().text = "call invalid".into();
        assert!(report.verify_sources(&bytes).is_err());
        let mut report = Image::parse(&bytes).unwrap().explain(None).unwrap();
        let leaf = report.graph.lines.get_mut(&(root + 19)).unwrap();
        let other = leaf.file + 4;
        leaf.file = other;
        report
            .traces
            .get_mut(&(root + 14))
            .unwrap()
            .steps
            .last_mut()
            .unwrap()
            .source
            .file = other;
        report.flow = Flow::derive(&report.graph, &report.traces);
        assert!(report.verify_sources(&bytes).is_err());
    }

    #[test]
    fn local_leaf_is_still_closed_and_missing_or_recursive_targets_stay_unknown() {
        let b = arithmetic(false, &[0x89, 0xf8, 0xc3]);
        let report = Image::parse(&b).unwrap().explain_local(None).unwrap();
        assert!(!report.graph.local_only && matches!(report.flow, Flow::Ready(_)));
        for (code, expected) in [
            (&[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3][..], "Recursive call"),
            (&[0xe8, 40, 0, 0, 0, 0xc3], "Missing target"),
            (&[0xe8, 1, 0, 0, 0], "Missing continuation"),
        ] {
            let sites = rows(&arithmetic(false, code), false);
            assert_eq!(sites[0].status, expected);
            assert!(!sites[0].verified);
        }
    }
}
