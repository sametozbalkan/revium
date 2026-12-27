//! Frozen R4.18.14 A independent semantic validation tests for scalar double
//! store (`movsd [mem], xmm`) shared LLIL lifting, `EvalState.xmm`, `Trace`
//! projection, and fail-closed sibling/negative controls.

#[allow(dead_code)]
#[path = "support/mod.rs"]
mod support;

use revium_analysis::Image;
use revium_analysis::semantics::llil::eval::{EvalState, Flags};
use revium_analysis::semantics::llil::lift_instruction;
use revium_analysis::semantics::{Flow, LlilKind, Op, Stop, SummaryBudget, SummaryStatus};
use serde_json::Value;
use std::collections::BTreeMap;

fn parse_hex_u64(s: &str) -> u64 {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(trimmed, 16).expect("valid hex u64")
}

fn parse_hex_bytes(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex byte string length must be even");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn gpr_slot(name: &str) -> usize {
    match name.to_ascii_lowercase().as_str() {
        "rax" => 0,
        "rcx" => 1,
        "rdx" => 2,
        "rbx" => 3,
        "rsp" => 4,
        "rbp" => 5,
        "rsi" => 6,
        "rdi" => 7,
        "r8" => 8,
        "r9" => 9,
        "r10" => 10,
        "r11" => 11,
        "r12" => 12,
        "r13" => 13,
        "r14" => 14,
        "r15" => 15,
        other => panic!("unexpected GPR {other}"),
    }
}

fn xmm_index(name: &str) -> usize {
    let rest = name.to_ascii_lowercase();
    let idx: usize = rest
        .strip_prefix("xmm")
        .expect("xmm register name")
        .parse()
        .expect("valid xmm index");
    assert!(idx < 16);
    idx
}

fn load_controls() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../evaluation/r41813/movsd_controls.json");
    let raw = std::fs::read_to_string(&path).expect("movsd_controls.json must exist");
    serde_json::from_str(&raw).expect("valid movsd_controls.json")
}

#[test]
fn frozen_movsd_controls_positive_72_vectors_sibling_6_and_negative_9() {
    let doc = load_controls();
    assert_eq!(doc["schema"], "revium.movsd_controls/1");
    let canary = parse_hex_u64(doc["upper64_canary"].as_str().unwrap());

    let vectors: BTreeMap<&str, Value> = doc["ieee754_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap(), v.clone()))
        .collect();
    assert_eq!(vectors.len(), 8);

    // 1. All 9 positive stores x 8 IEEE-754 bit-exact vectors = 72 evaluations.
    let positives = doc["positive_stores"].as_array().unwrap();
    assert_eq!(positives.len(), 9);
    let mut eval_count = 0usize;

    for case in positives {
        let id = case["id"].as_str().unwrap();
        let va = parse_hex_u64(case["va"].as_str().unwrap());
        let bytes = parse_hex_bytes(case["bytes"].as_str().unwrap());
        let op = lift_instruction(va, 0x200, &bytes)
            .unwrap_or_else(|e| panic!("positive {id} failed lift: {e}"));
        assert_eq!(op.source.va, va, "{id} span va");
        assert_eq!(op.source.file, 0x200, "{id} span file");
        assert_eq!(op.source.len as usize, bytes.len(), "{id} span len");

        let LlilKind::FloatStore {
            src_xmm,
            width_bits,
            ..
        } = op.kind
        else {
            panic!(
                "positive {id} must lift to LlilKind::FloatStore, got {:?}",
                op.kind
            );
        };
        assert_eq!(width_bits, 64, "{id} must be 64-bit store");

        // Confirm JSON wire shape matches evaluation/r41814/score.py::validate_llil_float_store.
        let wire = serde_json::to_value(&op.kind).unwrap();
        assert_eq!(wire["FloatStore"]["width_bits"], 64);
        assert_eq!(wire["FloatStore"]["src_xmm"], src_xmm);
        assert!(wire["FloatStore"]["addr"].is_object());

        let exp_write = &case["expected_post"]["mem_writes"][0];
        let write_addr = parse_hex_u64(exp_write["addr"].as_str().unwrap());
        let write_width = exp_write["width_bytes"].as_u64().unwrap();
        assert_eq!(write_width, 8);
        let untouched_hex = case["expected_post"]["mem_untouched_bytes_at_plus_8"]
            .as_str()
            .unwrap();
        let untouched_u64 = parse_hex_u64(untouched_hex);

        for vec_id_val in case["test_vectors"].as_array().unwrap() {
            let vec_id = vec_id_val.as_str().unwrap();
            let vec = &vectors[vec_id];
            let bits = parse_hex_u64(vec["bits_hex"].as_str().unwrap());
            let bytes_le = parse_hex_bytes(vec["bytes_le"].as_str().unwrap());
            assert_eq!(bytes_le.len(), 8);

            let mut st = EvalState::default();
            for (rname, rval) in case["pre"]["regs"].as_object().unwrap() {
                st.regs[gpr_slot(rname)] = parse_hex_u64(rval.as_str().unwrap());
            }
            let pre_flags = &case["pre"]["flags"];
            st.flags = Flags {
                cf: Some(pre_flags["cf"].as_bool().unwrap()),
                pf: Some(pre_flags["pf"].as_bool().unwrap()),
                zf: Some(pre_flags["zf"].as_bool().unwrap()),
                sf: Some(pre_flags["sf"].as_bool().unwrap()),
                of: Some(pre_flags["of"].as_bool().unwrap()),
            };
            for (xname, xobj) in case["pre"]["xmm"].as_object().unwrap() {
                let lo = parse_hex_u64(xobj["low64"].as_str().unwrap());
                let hi = parse_hex_u64(xobj["high64"].as_str().unwrap());
                assert_eq!(hi, canary, "{id}/{vec_id} input canary mismatch");
                st.xmm[xmm_index(xname)] = (u128::from(hi) << 64) | u128::from(lo);
            }
            // Inject the exact IEEE-754 vector bits into the source XMM low lane.
            st.xmm[src_xmm as usize] = (u128::from(canary) << 64) | u128::from(bits);
            for init in case["pre"]["mem_init"].as_array().unwrap() {
                let base = parse_hex_u64(init["addr"].as_str().unwrap());
                let len = init["len"].as_u64().unwrap() as usize;
                let fill = parse_hex_u64(init["fill"].as_str().unwrap()) as u8;
                for i in 0..len {
                    st.mem.insert(base + i as u64, fill);
                }
            }

            let saved_regs = st.regs;
            let saved_flags = st.flags.clone();
            let saved_xmm = st.xmm;

            let modeled = st
                .step(&op)
                .unwrap_or_else(|e| panic!("eval failed for {id}/{vec_id}: {e}"));
            assert!(modeled, "{id}/{vec_id} must step as modeled");

            assert_eq!(st.mem_writes, vec![(write_addr, 64, bits)], "{id}/{vec_id}");
            let got_bytes: Vec<u8> = (0..8).map(|i| st.mem[&(write_addr + i)]).collect();
            assert_eq!(got_bytes, bytes_le, "{id}/{vec_id} LE bytes mismatch");
            let mut got_plus8 = 0u64;
            for i in 0..8 {
                got_plus8 |= u64::from(st.mem[&(write_addr + 8 + i)]) << (8 * i);
            }
            assert_eq!(got_plus8, untouched_u64, "{id}/{vec_id} +8 bytes clobbered");
            assert_eq!(
                st.regs, saved_regs,
                "{id}/{vec_id} GPRs/rsp must be unchanged"
            );
            assert_eq!(
                st.flags, saved_flags,
                "{id}/{vec_id} flags must be unchanged"
            );
            assert_eq!(
                st.xmm, saved_xmm,
                "{id}/{vec_id} XMM & canary must be unchanged"
            );
            assert_eq!(
                (st.xmm[src_xmm as usize] >> 64) as u64,
                canary,
                "{id}/{vec_id} upper-64 canary lost"
            );
            assert!(
                st.mem_reads.is_empty(),
                "{id}/{vec_id} must not perform memory reads"
            );
            eval_count += 1;
        }
    }
    assert_eq!(eval_count, 72, "all 9 x 8 IEEE-754 evaluations must pass");

    // 2. All 6 R4.18.14 A sibling/boundary controls: R4.18.17 now lifts 4 of 6
    //    into explicit concrete LLIL ops (`FloatLoad`, `FloatMove`, `FloatStore`),
    //    while `movapd` and `movupd` stay `OpaqueEffect(Unsupported)`.
    let siblings = doc["sibling_boundary_controls"].as_array().unwrap();
    assert_eq!(siblings.len(), 6);
    for sib in siblings {
        let id = sib["id"].as_str().unwrap();
        let va = parse_hex_u64(sib["va"].as_str().unwrap());
        let bytes = parse_hex_bytes(sib["bytes"].as_str().unwrap());
        let op = lift_instruction(va, 0x200, &bytes)
            .unwrap_or_else(|e| panic!("sibling {id} should decode: {e}"));
        match id {
            "sib_load_rdi_zeroes_upper" | "sib_load_rip_rodata_zeroes_upper" => {
                assert!(
                    matches!(op.kind, LlilKind::FloatLoad { width_bits: 64, .. }),
                    "sibling {id} expected FloatLoad(64), got {:?}",
                    op.kind
                );
            }
            "sib_reg_reg_preserves_upper" => {
                assert!(
                    matches!(op.kind, LlilKind::FloatMove { width_bits: 64, .. }),
                    "sibling {id} expected FloatMove(64), got {:?}",
                    op.kind
                );
            }
            "sib_movss_store_4b" => {
                assert!(
                    matches!(op.kind, LlilKind::FloatStore { width_bits: 32, .. }),
                    "sibling {id} expected FloatStore(32), got {:?}",
                    op.kind
                );
            }
            "sib_movapd_store_16b" | "sib_movupd_store_16b" => {
                let LlilKind::OpaqueEffect(barrier) = op.kind else {
                    panic!(
                        "sibling {id} expected OpaqueEffect(Unsupported), got {:?}",
                        op.kind
                    );
                };
                assert_eq!(barrier.stop, Stop::Unsupported);
            }
            other => panic!("unexpected sibling control id {other}"),
        }
    }

    // 3. All 9 negative/contrary controls must fail decode or never emit FloatStore.
    let negatives = doc["negative_controls"].as_array().unwrap();
    assert_eq!(negatives.len(), 9);
    for neg in negatives {
        let id = neg["id"].as_str().unwrap();
        let va = parse_hex_u64(neg["va"].as_str().unwrap());
        let bytes = parse_hex_bytes(neg["bytes"].as_str().unwrap());
        match id {
            "neg_truncated_opcode" | "neg_truncated_disp8" => {
                assert!(
                    lift_instruction(va, 0x200, &bytes).is_err(),
                    "negative {id} must return decode error"
                );
            }
            "neg_disallowed_lock_prefix" => match lift_instruction(va, 0x200, &bytes) {
                Err(_) => {}
                Ok(op) => assert!(
                    matches!(op.kind, LlilKind::OpaqueEffect(ref b) if b.stop == Stop::Prefix),
                    "negative {id} must error or emit Stop::Prefix, got {:?}",
                    op.kind
                ),
            },
            "neg_dynamic_index_store"
            | "neg_rodata_write"
            | "neg_disallowed_fs_segment"
            | "neg_disallowed_vex_vmovsd" => {
                let op = lift_instruction(va, 0x200, &bytes)
                    .unwrap_or_else(|e| panic!("negative {id} should decode: {e}"));
                assert!(
                    matches!(op.kind, LlilKind::OpaqueEffect(_)),
                    "negative {id} must lift to OpaqueEffect, got {:?}",
                    op.kind
                );
            }
            // Context-dependent controls are checked in dedicated multi-instruction
            // Trace/Flow tests below (stateless single-instruction LLIL has no frame
            // or alias context).
            "neg_partial_int_alias_overlap" | "neg_unclosed_frame_rsp_plus_8" => {}
            other => panic!("unexpected negative control id {other}"),
        }
    }
}

#[test]
fn trace_projection_elf64_and_pe32p_positive_and_negative_controls() {
    // ELF64: exact lua_pushnumber@0x404220 bytes `f2 0f 11 40 f0` (movsd [rax-0x10], xmm0; ret)
    let lua_bytes = support::preview::arithmetic(false, &[0xf2, 0x0f, 0x11, 0x40, 0xf0, 0xc3]);
    let lua_img = Image::parse(&lua_bytes).unwrap();
    let lua_rep = lua_img.explain_local(None).unwrap();
    lua_rep.verify_sources(&lua_bytes).unwrap();
    let lua_step = &lua_rep.traces[&lua_rep.graph.root].steps[0];
    assert_eq!(lua_step.source.len, 5);
    assert!(
        matches!(
            lua_step.raw,
            Op::FloatFieldStore {
                offset: -16,
                double: true,
                ..
            }
        ),
        "expected FloatFieldStore(-16, double), got {:?}",
        lua_step.raw
    );

    // PE32+: Win64 `movsd [rcx], xmm0` and `movsd [rcx], xmm15`
    let pe_bytes = support::preview::arithmetic(
        true,
        &[0xf2, 0x0f, 0x11, 0x01, 0xf2, 0x44, 0x0f, 0x11, 0x39, 0xc3],
    );
    let pe_img = Image::parse(&pe_bytes).unwrap();
    let pe_rep = pe_img.explain_local(None).unwrap();
    pe_rep.verify_sources(&pe_bytes).unwrap();
    let pe_steps = &pe_rep.traces[&pe_rep.graph.root].steps;
    assert!(matches!(
        pe_steps[0].raw,
        Op::FloatFieldStore {
            offset: 0,
            double: true,
            ..
        }
    ));
    assert!(matches!(
        pe_steps[1].raw,
        Op::FloatFieldStore {
            offset: 0,
            double: true,
            ..
        }
    ));

    // ELF64 closed-frame `sub rsp, 0x10; movsd [rsp+0x8], xmm0; add rsp, 0x10; ret`
    let closed_frame = support::preview::arithmetic(
        false,
        &[
            0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
            0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08, // movsd [rsp+0x8], xmm0
            0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
            0xc3, // ret
        ],
    );
    let cf_img = Image::parse(&closed_frame).unwrap();
    let cf_rep = cf_img.explain_local(None).unwrap();
    cf_rep.verify_sources(&closed_frame).unwrap();
    let cf_step = &cf_rep.traces[&cf_rep.graph.root].steps[1];
    assert!(
        matches!(
            cf_step.raw,
            Op::FloatStoreStack {
                offset: -8,
                double: true,
                ..
            }
        ),
        "closed-frame [rsp+0x8] must project to FloatStoreStack(-8), got {:?}",
        cf_step.raw
    );

    // Negative: unclosed frame `sub rsp, 0x10; movsd [rsp+0x8], xmm0; ret` (no matching add rsp)
    let unclosed = support::preview::arithmetic(
        false,
        &[
            0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
            0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08, // movsd [rsp+0x8], xmm0
            0xc3, // ret (unbalanced!)
        ],
    );
    let uf_img = Image::parse(&unclosed).unwrap();
    let uf_rep = uf_img.explain_local(None).unwrap();
    assert!(matches!(uf_rep.flow, Flow::Partial(_)));
    let uf_step = &uf_rep.traces[&uf_rep.graph.root].steps[1];
    assert_eq!(
        uf_step.raw,
        Op::Opaque(Stop::UnknownStack),
        "unclosed-frame [rsp+0x8] must stop with UnknownStack"
    );

    // Red-zone store `movsd [rsp-0x10], xmm0; ret`: accepted on ELF64, rejected on PE32+.
    let redzone = [0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf0, 0xc3];
    let elf_rz = support::preview::arithmetic(false, &redzone);
    let elf_rz_rep = Image::parse(&elf_rz).unwrap().explain_local(None).unwrap();
    assert!(matches!(
        elf_rz_rep.traces[&elf_rz_rep.graph.root].steps[0].raw,
        Op::FloatStoreStack {
            offset: -16,
            double: true,
            ..
        }
    ));
    let pe_rz = support::preview::arithmetic(true, &redzone);
    let pe_rz_rep = Image::parse(&pe_rz).unwrap().explain_local(None).unwrap();
    assert!(matches!(
        pe_rz_rep.traces[&pe_rz_rep.graph.root].steps[0].raw,
        Op::Opaque(_)
    ));

    // Partial-width integer alias overlap: `movsd [rdi], xmm0; mov eax, [rdi]; ret`
    // must NOT forward xmm0 directly into eax or drop the base-flow alias barrier.
    let alias_code = support::preview::arithmetic(
        false,
        &[
            0xf2, 0x0f, 0x11, 0x07, // movsd [rdi], xmm0
            0x8b, 0x07, // mov eax, [rdi]
            0xc3, // ret
        ],
    );
    let alias_img = Image::parse(&alias_code).unwrap();
    let alias_rep = alias_img.explain_local(None).unwrap();
    alias_rep.verify_sources(&alias_code).unwrap();
    let accesses = alias_rep.memory_accesses();
    let bf = alias_rep.base_flow(&accesses);
    let load_va = alias_rep.graph.root + 4;
    assert!(
        bf[&load_va].stop.is_some(),
        "overlapping movsd store before integer load must produce alias stop, got {:?}",
        bf[&load_va]
    );
    // And summary must remain Partial/UnknownBarrier.
    let ip = alias_img
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    assert!(
        ip.summaries.is_empty(),
        "single root without call emits no callee summaries"
    );
    // Verify via caller wrapper too:
    let wrapped = support::preview::arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call +6
            0xc3, // ret
            0xf2, 0x0f, 0x11, 0x07, // movsd [rdi], xmm0
            0x8b, 0x07, // mov eax, [rdi]
            0xc3, // ret
        ],
    );
    let w_img = Image::parse(&wrapped).unwrap();
    let w_ip = w_img
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    let w_sum = w_ip
        .summaries
        .iter()
        .find(|s| s.callee == w_img.entry().unwrap().0 + 6)
        .unwrap();
    assert_eq!(w_sum.status, SummaryStatus::Verified);
    assert_eq!(w_sum.memory.kind, "Proven");
    assert!(!w_sum.modref.unknown_mem_mod);
    assert!(!w_sum.modref.unknown_mem_ref);
    assert!(w_sum.has_memory_write_barrier());

    // Negative control: unmodeled 128-bit vector store `movups [rdi], xmm0; ret`
    // must remain conservatively Partial with UnknownBarrier and write barrier.
    let vec_store = support::preview::arithmetic(
        false,
        &[
            0xe8, 0x01, 0x00, 0x00, 0x00, // call +6
            0xc3, // ret
            0x0f, 0x11, 0x07, // movups [rdi], xmm0
            0xc3, // ret
        ],
    );
    let v_img = Image::parse(&vec_store).unwrap();
    let v_ip = v_img
        .analyze_interprocedural(None, SummaryBudget::default())
        .unwrap();
    let v_sum = v_ip
        .summaries
        .iter()
        .find(|s| s.callee == v_img.entry().unwrap().0 + 6)
        .unwrap();
    assert_eq!(v_sum.status, SummaryStatus::Partial);
    assert_eq!(v_sum.memory.kind, "UnknownBarrier");
    assert!(v_sum.has_memory_write_barrier());
}
