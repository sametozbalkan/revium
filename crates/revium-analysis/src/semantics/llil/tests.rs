use super::eval::{EvalState, Flags};
use super::*;
use std::collections::BTreeMap;

fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("valid hex u64")
}

fn parse_hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn slot_index(name: &str) -> usize {
    match name.to_ascii_uppercase().as_str() {
        "RAX" => 0,
        "RCX" => 1,
        "RDX" => 2,
        "RBX" => 3,
        "RSP" => 4,
        "RBP" => 5,
        "RSI" => 6,
        "RDI" => 7,
        "R8" => 8,
        "R9" => 9,
        "R10" => 10,
        "R11" => 11,
        "R12" => 12,
        "R13" => 13,
        "R14" => 14,
        "R15" => 15,
        other => panic!("unknown register {other}"),
    }
}

/// Differential check of Revium's native pure-Rust `iced-x86` -> LLIL lifter
/// against all 40 frozen R4.15.6 controls (32 positive / 54 concrete vectors
/// and 8 negative/truncated/illegal/opaque controls) that were cross-checked
/// against the out-of-tree Wazabin + `icicle_ghidra` SLEIGH oracle.
#[test]
fn llil_matches_all_40_r4156_sleigh_oracle_controls() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../evaluation/r4156/controls.json");
    let raw = std::fs::read_to_string(&path).expect("r4156 controls.json present");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid controls JSON");
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 40);

    let mut positive_passed = 0usize;
    let mut vectors_passed = 0usize;
    let mut negative_passed = 0usize;

    for c in cases {
        let id = c["id"].as_str().unwrap();
        let va = parse_hex_u64(c["va"].as_str().unwrap());
        let bytes = parse_hex_bytes(c["bytes"].as_str().unwrap());
        let kind = c["kind"].as_str().unwrap();

        match kind {
            "reject_truncated" | "reject_invalid" | "reject_illegal" => {
                match lift_instruction(va, 0x100, &bytes) {
                    Err(_) => negative_passed += 1,
                    Ok(op) => {
                        assert!(
                            matches!(op.kind, LlilKind::OpaqueEffect(_)),
                            "negative control {id} must fail decode or become OpaqueEffect, got {:?}",
                            op.kind
                        );
                        negative_passed += 1;
                    }
                }
            }
            "opaque" | "opaque_trap" | "opaque_system" => {
                let op = lift_instruction(va, 0x100, &bytes)
                    .unwrap_or_else(|e| panic!("opaque control {id} should decode: {e}"));
                assert_eq!(op.source.len as usize, bytes.len(), "span len for {id}");
                let LlilKind::OpaqueEffect(barrier) = op.kind else {
                    panic!(
                        "opaque control {id} must lift to OpaqueEffect, got {:?}",
                        op.kind
                    );
                };
                assert!(barrier.clobbers_flags, "{id} must clobber flags");
                assert!(barrier.memory_barrier, "{id} must be memory barrier");
                negative_passed += 1;
            }
            "semantic" => {
                let op = lift_instruction(va, 0x100, &bytes)
                    .unwrap_or_else(|e| panic!("positive control {id} failed decode: {e}"));
                assert_eq!(op.source.va, va, "span va for {id}");
                assert_eq!(op.source.len as usize, bytes.len(), "span len for {id}");
                assert!(
                    !matches!(op.kind, LlilKind::OpaqueEffect(_)),
                    "positive control {id} should be modeled in LLIL, got {:?}",
                    op.kind
                );
                let vectors = c["vectors"].as_array().unwrap();
                for v in vectors {
                    let label = v["label"].as_str().unwrap();
                    let mut st = EvalState {
                        fs_base: parse_hex_u64(v["fs_base"].as_str().unwrap()),
                        flags: Flags {
                            cf: v["flags_in"]["CF"].as_u64().map(|x| x != 0),
                            zf: v["flags_in"]["ZF"].as_u64().map(|x| x != 0),
                            sf: v["flags_in"]["SF"].as_u64().map(|x| x != 0),
                            of: v["flags_in"]["OF"].as_u64().map(|x| x != 0),
                            pf: Some(false),
                        },
                        ..Default::default()
                    };
                    for (rname, rval) in v["regs_in"].as_object().unwrap() {
                        st.regs[slot_index(rname)] = parse_hex_u64(rval.as_str().unwrap());
                    }
                    for (addr_s, hex_b) in v["mem_in"].as_object().unwrap() {
                        let base = parse_hex_u64(addr_s);
                        for (i, b) in parse_hex_bytes(hex_b.as_str().unwrap())
                            .into_iter()
                            .enumerate()
                        {
                            st.mem.insert(base + i as u64, b);
                        }
                    }

                    let modeled = st
                        .step(&op)
                        .unwrap_or_else(|e| panic!("eval failed for {id}/{label}: {e}"));
                    assert!(modeled, "{id}/{label} must step as modeled");

                    let exp = &v["expected"];
                    for (rname, rval) in exp["regs"].as_object().unwrap() {
                        let want = parse_hex_u64(rval.as_str().unwrap());
                        let got = st.regs[slot_index(rname)];
                        assert_eq!(
                            got, want,
                            "{id}/{label} reg {rname}: got {got:#x}, want {want:#x}"
                        );
                    }
                    let exp_flags = exp["flags"].as_object().unwrap();
                    for (fname, fval) in exp_flags {
                        if let Some(want_n) = fval.as_u64() {
                            let want = want_n != 0;
                            let got = match fname.as_str() {
                                "CF" => st.flags.cf,
                                "ZF" => st.flags.zf,
                                "SF" => st.flags.sf,
                                "OF" => st.flags.of,
                                _ => continue,
                            };
                            assert_eq!(
                                got,
                                Some(want),
                                "{id}/{label} flag {fname}: got {got:?}, want Some({want})"
                            );
                        }
                    }
                    let exp_reads = exp["mem_reads"].as_array().unwrap();
                    assert_eq!(
                        st.mem_reads.len(),
                        exp_reads.len(),
                        "{id}/{label} mem_reads count (single-load RMW, no redundant loads)"
                    );
                    for (got, want) in st.mem_reads.iter().zip(exp_reads) {
                        let want_addr = parse_hex_u64(want["addr"].as_str().unwrap());
                        let want_size = want["size"].as_u64().unwrap() as u8 * 8;
                        let want_val = parse_hex_u64(want["value"].as_str().unwrap());
                        assert_eq!(
                            *got,
                            (want_addr, want_size, want_val),
                            "{id}/{label} mem_read mismatch"
                        );
                    }
                    let exp_writes = exp["mem_writes"].as_array().unwrap();
                    assert_eq!(
                        st.mem_writes.len(),
                        exp_writes.len(),
                        "{id}/{label} mem_writes count"
                    );
                    for (got, want) in st.mem_writes.iter().zip(exp_writes) {
                        let want_addr = parse_hex_u64(want["addr"].as_str().unwrap());
                        let want_size = want["size"].as_u64().unwrap() as u8 * 8;
                        let want_val = parse_hex_u64(want["value"].as_str().unwrap());
                        assert_eq!(
                            *got,
                            (want_addr, want_size, want_val),
                            "{id}/{label} mem_write mismatch"
                        );
                    }
                    let want_rip = parse_hex_u64(exp["next_rip"].as_str().unwrap());
                    let got_rip = st.next_ip.unwrap_or(va + bytes.len() as u64);
                    assert_eq!(
                        got_rip, want_rip,
                        "{id}/{label} next_rip: got {got_rip:#x}, want {want_rip:#x}"
                    );
                    vectors_passed += 1;
                }
                positive_passed += 1;
            }
            other => panic!("unexpected kind {other}"),
        }
    }

    assert_eq!(
        positive_passed, 32,
        "all 32 positive R4.15.6 cases must pass"
    );
    assert_eq!(vectors_passed, 54, "all 54 concrete vectors must pass");
    assert_eq!(
        negative_passed, 8,
        "all 8 negative/opaque controls must pass"
    );
    let _ = BTreeMap::<u64, u8>::new();
}

#[test]
fn narrow_shift_over_width_and_lea_segment_override_are_sound() {
    // shl al, 9 (c0 e0 09): count 9 > 8 must not panic and must leave CF/OF undefined.
    let op = lift_instruction(0x1000, 0x100, &[0xc0, 0xe0, 0x09]).unwrap();
    let mut st = EvalState::default();
    st.regs[0] = 0x1122_3344_5566_77ff;
    st.flags.cf = Some(true);
    st.flags.of = Some(true);
    assert!(st.step(&op).unwrap());
    assert_eq!(st.regs[0] & 0xff, 0);
    assert_eq!(st.flags.cf, None);
    assert_eq!(st.flags.of, None);

    // lea rax, fs:[rdi + 8] (64 48 8d 47 08): x86-64 LEA ignores FS base.
    let lea = lift_instruction(0x1000, 0x100, &[0x64, 0x48, 0x8d, 0x47, 0x08]).unwrap();
    let mut st2 = EvalState {
        fs_base: 0xdead_beef_0000,
        ..Default::default()
    };
    st2.regs[7] = 0x2000;
    assert!(st2.step(&lea).unwrap());
    assert_eq!(st2.regs[0], 0x2008);
}

#[test]
fn shifts_and_rotates_match_intel_sdm_not_ghidra_shrflags_bug() {
    // shr rax, 1 (48 d1 e8): count == 1 => OF = MSB(orig), CF = old bit 0.
    let shr1 = lift_instruction(0x1000, 0, &[0x48, 0xd1, 0xe8]).unwrap();
    let mut st = EvalState::default();
    st.regs[0] = 0x8000_0000_0000_0001;
    assert!(st.step(&shr1).unwrap());
    assert_eq!(st.regs[0], 0x4000_0000_0000_0000);
    assert_eq!(st.flags.cf, Some(true));
    assert_eq!(st.flags.of, Some(true));

    // shr rax, cl (48 d3 e8) with cl = 64 => masked count 0 preserves ALL flags.
    let shr_cl = lift_instruction(0x1000, 0, &[0x48, 0xd3, 0xe8]).unwrap();
    let saved_flags = Flags {
        cf: Some(true),
        pf: Some(false),
        zf: Some(true),
        sf: Some(true),
        of: Some(true),
    };
    let mut st0 = EvalState {
        flags: saved_flags.clone(),
        ..Default::default()
    };
    st0.regs[0] = 0x8000_0000_0000_0001;
    st0.regs[1] = 64;
    assert!(st0.step(&shr_cl).unwrap());
    assert_eq!(st0.regs[0], 0x8000_0000_0000_0001);
    assert_eq!(st0.flags, saved_flags);

    // shr rax, cl with cl = 65 => masked count 1 => OF = MSB(orig) (guards Ghidra shrflags bug!).
    let mut st65 = EvalState::default();
    st65.regs[0] = 0x8000_0000_0000_0000;
    st65.regs[1] = 65;
    assert!(st65.step(&shr_cl).unwrap());
    assert_eq!(st65.regs[0], 0x4000_0000_0000_0000);
    assert_eq!(st65.flags.of, Some(true));
    assert_eq!(st65.flags.cf, Some(false));

    // shr rax, 2 (48 c1 e8 02): count > 1 => OF is undefined (None).
    let shr2 = lift_instruction(0x1000, 0, &[0x48, 0xc1, 0xe8, 0x02]).unwrap();
    let mut st2 = EvalState {
        flags: saved_flags.clone(),
        ..Default::default()
    };
    st2.regs[0] = 0x8000_0000_0000_0002;
    assert!(st2.step(&shr2).unwrap());
    assert_eq!(st2.flags.of, None);
    assert_eq!(st2.flags.cf, Some(true));

    // rol rax, 1 (48 d1 c0): does NOT modify ZF/SF/PF.
    let rol1 = lift_instruction(0x1000, 0, &[0x48, 0xd1, 0xc0]).unwrap();
    let mut str1 = EvalState {
        flags: Flags {
            cf: Some(false),
            pf: Some(true),
            zf: Some(true),
            sf: Some(true),
            of: Some(false),
        },
        ..Default::default()
    };
    str1.regs[0] = 0x8000_0000_0000_0000;
    assert!(str1.step(&rol1).unwrap());
    assert_eq!(str1.regs[0], 1);
    assert_eq!(str1.flags.cf, Some(true));
    assert_eq!(str1.flags.of, Some(true));
    assert_eq!(str1.flags.zf, Some(true));
    assert_eq!(str1.flags.sf, Some(true));
    assert_eq!(str1.flags.pf, Some(true));
}
