//! Native Revium x86-64 baseline evaluator for R4.15.6.
//! Built and run outside the Revium workspace against the frozen controls.json.

use revium_analysis::{
    Image,
    semantics::{Flow, Op},
};
use revium_core::Va;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    hint::black_box,
    path::PathBuf,
    time::Instant,
};

const BASE_VA: u64 = 0x1000;
const SEG_OFFSET: u64 = 0x100;

#[derive(Deserialize)]
struct Controls {
    cases: Vec<ControlCase>,
}

#[derive(Deserialize)]
struct ControlCase {
    id: String,
    category: String,
    bytes: String,
    expected_len: usize,
    input_len: usize,
    kind: String,
}

#[derive(Serialize)]
struct NativeCaseResult {
    id: String,
    category: String,
    kind: String,
    bytes: String,
    expected_len: usize,
    decoded: bool,
    decoded_len: usize,
    display: String,
    span_matches_input: bool,
    status: String,
    flow_ready: bool,
    flow_note: String,
    lifted_op: String,
    memory_accesses: Vec<NativeMemRow>,
    verify_sources_ok: bool,
}

#[derive(Serialize)]
struct NativeMemRow {
    site: String,
    kind: String,
    action: String,
    bits: u32,
    verified: bool,
    location: String,
}

#[derive(Serialize)]
struct NativeReport {
    schema: String,
    host: String,
    case_count: usize,
    positive_count: usize,
    positive_modeled_count: usize,
    positive_deferred_or_partial_count: usize,
    positive_opaque_count: usize,
    negative_rejected_count: usize,
    negative_opaque_count: usize,
    cold_first_parse_explain_us: u64,
    warm_batch_iterations: usize,
    warm_batch_instructions: usize,
    warm_total_us: u64,
    warm_ns_per_instruction: f64,
    cases: Vec<NativeCaseResult>,
}

fn parse_hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex"))
        .collect()
}

/// Build a minimal valid ELF64 x86-64 image with one executable PT_LOAD at VA 0x1000.
fn build_elf(code: &[u8], exact_len: bool, rip_data: Option<(usize, &[u8])>) -> Vec<u8> {
    let min_size = if exact_len {
        code.len()
    } else {
        let mut sz = code.len().max(0x40);
        if let Some((off, data)) = rip_data {
            sz = sz.max(off + data.len());
        }
        sz
    };
    let seg_size = min_size as u64;
    let total_len = SEG_OFFSET as usize + min_size;
    let mut buf = vec![0u8; total_len];

    // ELF64 header (64 bytes)
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    buf[24..32].copy_from_slice(&BASE_VA.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff = 0 (stripped)
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header PT_LOAD (56 bytes at offset 64)
    let ph = 64usize;
    buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[ph + 8..ph + 16].copy_from_slice(&SEG_OFFSET.to_le_bytes()); // p_offset
    buf[ph + 16..ph + 24].copy_from_slice(&BASE_VA.to_le_bytes()); // p_vaddr
    buf[ph + 24..ph + 32].copy_from_slice(&BASE_VA.to_le_bytes()); // p_paddr
    buf[ph + 32..ph + 40].copy_from_slice(&seg_size.to_le_bytes()); // p_filesz
    buf[ph + 40..ph + 48].copy_from_slice(&seg_size.to_le_bytes()); // p_memsz
    buf[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes()); // p_align = 1

    let seg = &mut buf[SEG_OFFSET as usize..];
    seg[..code.len()].copy_from_slice(code);
    if !exact_len && code.len() < seg.len() {
        // Terminate normal single-instruction controls with RET (0xc3).
        seg[code.len()] = 0xc3;
    }
    if let Some((off, data)) = rip_data {
        seg[off..off + data.len()].copy_from_slice(data);
    }
    buf
}

fn evaluate_case(c: &ControlCase) -> NativeCaseResult {
    let raw = parse_hex(&c.bytes);
    let exact_len = c.kind == "reject_truncated";
    let elf = if c.id == "rip_load32" {
        build_elf(&raw, false, Some((0x16, &0x1234_5678u32.to_le_bytes())))
    } else if c.id == "branch_ja" {
        // Place RET at both fallthrough (0x1002) and branch target (0x1012).
        let mut code = vec![0x90u8; 0x13];
        code[0..raw.len()].copy_from_slice(&raw);
        code[raw.len()] = 0xc3;
        code[0x12] = 0xc3;
        build_elf(&code, true, None)
    } else {
        build_elf(&raw, exact_len, None)
    };

    let image = Image::parse(&elf).expect("valid synthetic ELF");
    match image.explain(Some(Va(BASE_VA))) {
        Err(err) => NativeCaseResult {
            id: c.id.clone(),
            category: c.category.clone(),
            kind: c.kind.clone(),
            bytes: c.bytes.clone(),
            expected_len: c.expected_len,
            decoded: false,
            decoded_len: 0,
            display: format!("rejected: {err}"),
            span_matches_input: c.kind == "reject_truncated" || c.kind == "reject_illegal",
            status: "decoder_rejected".into(),
            flow_ready: false,
            flow_note: err.to_string(),
            lifted_op: String::new(),
            memory_accesses: Vec::new(),
            verify_sources_ok: false,
        },
        Ok(report) => {
            let verify_ok = report.verify_sources(&elf).is_ok();
            let line = report.graph.lines.get(&BASE_VA).expect("entry line");
            let trace = report.traces.get(&BASE_VA).expect("entry trace");
            let step = trace.steps.first().expect("entry step");
            let is_partial = matches!(report.flow, Flow::Partial(_));
            let flow_note = match &report.flow {
                Flow::Ready(_) => "ready".into(),
                Flow::Partial(reason) => reason.clone(),
            };
            let status = match step.raw {
                Op::Opaque(_) => "opaque".into(),
                op if op.modeled(is_partial) => "modeled".into(),
                _ => "deferred_partial".into(),
            };
            let memory_accesses = report
                .memory_accesses()
                .into_iter()
                .filter(|m| m.site == BASE_VA)
                .map(|m| NativeMemRow {
                    site: format!("0x{:016x}", m.site),
                    kind: m.kind,
                    action: m.action,
                    bits: m.bits,
                    verified: m.verified,
                    location: m.location,
                })
                .collect();
            let decoded_len = line.bytes.len();
            NativeCaseResult {
                id: c.id.clone(),
                category: c.category.clone(),
                kind: c.kind.clone(),
                bytes: c.bytes.clone(),
                expected_len: c.expected_len,
                decoded: true,
                decoded_len,
                display: line.text.clone(),
                span_matches_input: decoded_len == c.input_len
                    && step.source.va == BASE_VA
                    && step.source.file == SEG_OFFSET
                    && usize::from(step.source.len) == decoded_len,
                status,
                flow_ready: !is_partial,
                flow_note,
                lifted_op: format!("{:?}", step.raw),
                memory_accesses,
                verify_sources_ok: verify_ok,
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let controls_path = PathBuf::from(
        args.get(1)
            .expect("usage: native_eval <controls.json> [out.json] [--bench-only]"),
    );
    let out_path = args.get(2).filter(|a| !a.starts_with("--")).map(PathBuf::from);
    let bench_only = args.iter().any(|a| a == "--bench-only");

    let text = fs::read_to_string(&controls_path).expect("read controls.json");
    let controls: Controls = serde_json::from_str(&text).expect("parse controls.json");

    // Cold single-image measurement on the first case.
    let first_raw = parse_hex(&controls.cases[0].bytes);
    let first_elf = build_elf(&first_raw, false, None);
    let t_cold = Instant::now();
    {
        let img = Image::parse(&first_elf).expect("cold parse");
        let rep = img.explain(Some(Va(BASE_VA))).expect("cold explain");
        black_box(rep.traces.len());
    }
    let cold_us = t_cold.elapsed().as_micros() as u64;

    // Warm benchmark: decode + lift all 32 semantic cases repeatedly via Revium's real pipeline.
    let mut bench_elfs: Vec<Vec<u8>> = Vec::new();
    for c in &controls.cases {
        if c.kind == "semantic" {
            let raw = parse_hex(&c.bytes);
            let elf = if c.id == "rip_load32" {
                build_elf(&raw, false, Some((0x16, &0x1234_5678u32.to_le_bytes())))
            } else if c.id == "branch_ja" {
                let mut code = vec![0x90u8; 0x13];
                code[0..raw.len()].copy_from_slice(&raw);
                code[raw.len()] = 0xc3;
                code[0x12] = 0xc3;
                build_elf(&code, true, None)
            } else {
                build_elf(&raw, false, None)
            };
            bench_elfs.push(elf);
        }
    }

    let warm_iters = 500usize;
    let t_warm = Instant::now();
    let mut total_insts = 0usize;
    for _ in 0..warm_iters {
        for elf in &bench_elfs {
            let img = Image::parse(elf).expect("warm parse");
            let rep = img.explain(Some(Va(BASE_VA))).expect("warm explain");
            total_insts += rep.graph.lines.len();
            black_box(&rep.traces);
        }
    }
    let warm_us = t_warm.elapsed().as_micros() as u64;

    if bench_only {
        println!(
            "native bench: cold_us={cold_us} warm_us={warm_us} total_insts={total_insts} ns_per_inst={:.1}",
            (warm_us as f64 * 1000.0) / (total_insts as f64)
        );
        return;
    }

    let results: Vec<NativeCaseResult> = controls.cases.iter().map(evaluate_case).collect();
    let positive_count = results.iter().filter(|r| r.kind == "semantic").count();
    let positive_modeled_count = results
        .iter()
        .filter(|r| r.kind == "semantic" && r.status == "modeled")
        .count();
    let positive_deferred_or_partial_count = results
        .iter()
        .filter(|r| r.kind == "semantic" && r.status == "deferred_partial")
        .count();
    let positive_opaque_count = results
        .iter()
        .filter(|r| r.kind == "semantic" && r.status == "opaque")
        .count();
    let negative_rejected_count = results
        .iter()
        .filter(|r| r.kind != "semantic" && r.status == "decoder_rejected")
        .count();
    let negative_opaque_count = results
        .iter()
        .filter(|r| r.kind != "semantic" && r.status == "opaque")
        .count();

    let host = format!("{}-{}", env::consts::OS, env::consts::ARCH);
    let report = NativeReport {
        schema: "revium-r4156-native-baseline-v1".into(),
        host,
        case_count: results.len(),
        positive_count,
        positive_modeled_count,
        positive_deferred_or_partial_count,
        positive_opaque_count,
        negative_rejected_count,
        negative_opaque_count,
        cold_first_parse_explain_us: cold_us,
        warm_batch_iterations: warm_iters,
        warm_batch_instructions: total_insts,
        warm_total_us: warm_us,
        warm_ns_per_instruction: (warm_us as f64 * 1000.0) / (total_insts as f64),
        cases: results,
    };

    let json = serde_json::to_string_pretty(&report).expect("serialize report") + "\n";
    if let Some(path) = out_path {
        fs::write(&path, &json).expect("write output");
        eprintln!(
            "Native baseline written to {}: modeled={}/{}, deferred={}, opaque={}, neg_rejected={}, neg_opaque={}",
            path.display(),
            positive_modeled_count,
            positive_count,
            positive_deferred_or_partial_count,
            positive_opaque_count,
            negative_rejected_count,
            negative_opaque_count
        );
    } else {
        print!("{json}");
    }
}
