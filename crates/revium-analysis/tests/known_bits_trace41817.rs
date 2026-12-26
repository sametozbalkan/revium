//! R4.18.17 integration regressions for `KnownBits`, narrow register lane
//! preservation (`al`/`ax`/`ah`), `movsxd` `IndexedLoad` 4-byte read width,
//! `ror r64, imm`, `ucomisd; sete`, `test ah, imm`, multi-byte `nop`, and
//! strict unclosed `[rsp]` `UnknownStack` stops.
use revium_analysis::Image;
use revium_analysis::semantics::known_bits::{BitWidth, KnownBits, RegLane};
use revium_analysis::semantics::{Flow, Op, Stop};

/// Minimal valid ELF64 x86-64 image with a single executable `.text` segment at
/// `0x401000` and optional read-only `.rodata` at `0x402000`.
fn elf64(code: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // 64-bit
    b[5] = 1; // little-endian
    b[6] = 1; // version
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // entry
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
    // PT_LOAD RX at 0x401000, file offset 0x1000, size 0x1000
    let p = 64usize;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    b[p + 8..p + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[p + 24..p + 32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    b[0x1000..0x1000 + code.len()].copy_from_slice(code);
    b
}

/// Minimal ELF64 with `.text` (RX @ `0x401000`) and `.rodata` or `.data` @ `0x402000`.
fn elf64_with_data(code: &[u8], data: &[u8], read_only: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x3000];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&62u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&2u16.to_le_bytes());
    let p = 64usize;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    b[p + 8..p + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 16..p + 24].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[p + 24..p + 32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    b[p + 32..p + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 40..p + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    let q = 64 + 56;
    b[q..q + 4].copy_from_slice(&1u32.to_le_bytes());
    b[q + 4..q + 8].copy_from_slice(&(if read_only { 4u32 } else { 6u32 }).to_le_bytes());
    b[q + 8..q + 16].copy_from_slice(&0x2000u64.to_le_bytes());
    b[q + 16..q + 24].copy_from_slice(&0x40_2000u64.to_le_bytes());
    b[q + 24..q + 32].copy_from_slice(&0x40_2000u64.to_le_bytes());
    b[q + 32..q + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    b[q + 40..q + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    b[q + 48..q + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    b[0x1000..0x1000 + code.len()].copy_from_slice(code);
    b[0x2000..0x2000 + data.len()].copy_from_slice(data);
    b
}

#[test]
fn narrow_register_writes_al_ax_ah_preserve_upper_64_bits() {
    // mov rax, rdi; mov al, sil; ret
    let al_bytes = elf64(&[0x48, 0x89, 0xf8, 0x40, 0x88, 0xf0, 0xc3]);
    let al_rep = Image::parse(&al_bytes).unwrap().explain(None).unwrap();
    al_rep.verify_sources(&al_bytes).unwrap();
    let Flow::Ready(al_prog) = al_rep.flow else {
        panic!("expected Ready for mov al: {:?}", al_rep.flow);
    };
    let al_c = al_prog.c_valid(false).unwrap();
    assert!(
        al_c.signature.starts_with("uint64_t "),
        "{}",
        al_c.signature
    );
    assert!(
        al_c.source.contains("0xffffffffffffff00ull"),
        "{}",
        al_c.source
    );

    // mov rax, rdi; mov ax, si; ret
    let ax_bytes = elf64(&[0x48, 0x89, 0xf8, 0x66, 0x89, 0xf0, 0xc3]);
    let ax_rep = Image::parse(&ax_bytes).unwrap().explain(None).unwrap();
    ax_rep.verify_sources(&ax_bytes).unwrap();
    let Flow::Ready(ax_prog) = ax_rep.flow else {
        panic!("expected Ready for mov ax: {:?}", ax_rep.flow);
    };
    let ax_c = ax_prog.c_valid(false).unwrap();
    assert!(
        ax_c.signature.starts_with("uint64_t "),
        "{}",
        ax_c.signature
    );
    assert!(
        ax_c.source.contains("0xffffffffffff0000ull"),
        "{}",
        ax_c.source
    );

    // mov rax, rdi; mov ah, dl; ret
    let ah_bytes = elf64(&[0x48, 0x89, 0xf8, 0x88, 0xd4, 0xc3]);
    let ah_rep = Image::parse(&ah_bytes).unwrap().explain(None).unwrap();
    ah_rep.verify_sources(&ah_bytes).unwrap();
    let Flow::Ready(ah_prog) = ah_rep.flow else {
        panic!("expected Ready for mov ah: {:?}", ah_rep.flow);
    };
    let ah_c = ah_prog.c_valid(false).unwrap();
    assert!(
        ah_c.signature.starts_with("uint64_t "),
        "{}",
        ah_c.signature
    );
    assert!(
        ah_c.source.contains("0xffffffffffff00ffull"),
        "{}",
        ah_c.source
    );
}

#[test]
fn movsxd_indexed_load_reports_32_bit_read_width_and_64_bit_result() {
    // movsxd rax, dword ptr [rdi + rsi*4 + 0x10]; ret
    let bytes = elf64(&[0x48, 0x63, 0x44, 0xb7, 0x10, 0xc3]);
    let rep = Image::parse(&bytes).unwrap().explain(None).unwrap();
    rep.verify_sources(&bytes).unwrap();
    let step = &rep.traces[&0x40_1000].steps[0];
    assert!(matches!(
        step.raw,
        Op::IndexedLoad {
            bits: 32,
            signed: true,
            ..
        }
    ));
    let eff = step.effect();
    assert!(eff.contains("read_le32("), "{eff}");
    assert!(!eff.contains("read_le64"), "{eff}");
    let mems = rep.memory_accesses();
    assert_eq!(mems.len(), 1);
    assert_eq!(
        (mems[0].bits, mems[0].signed, mems[0].verified),
        (32, true, true)
    );
    let Flow::Ready(prog) = rep.flow else {
        panic!("expected Ready: {:?}", rep.flow);
    };
    let c = prog.c_valid(false).unwrap();
    assert!(
        c.source.contains("sign_extend_i64(read_le32("),
        "{}",
        c.source
    );
}

#[test]
fn known_bits_elides_redundant_low32_mask_without_mutating_raw_ssa() {
    // mov eax, edi; mov ecx, 0xffffffff; and rax, rcx; ret
    let bytes = elf64(&[
        0x89, 0xf8, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x48, 0x21, 0xc8, 0xc3,
    ]);
    let rep = Image::parse(&bytes).unwrap().explain(None).unwrap();
    rep.verify_sources(&bytes).unwrap();
    let Flow::Ready(prog) = rep.flow else {
        panic!("expected Ready: {:?}", rep.flow);
    };
    let raw_ssa = prog.rows(false);
    assert!(
        raw_ssa.iter().any(|r| r.text.contains("&")),
        "raw SSA must preserve the original AND instruction: {raw_ssa:?}"
    );
    let c_valid = prog.c_valid(false).unwrap();
    assert!(
        !c_valid.source.contains(" & "),
        "KnownBits should elide redundant low-32 mask in C99:\n{}",
        c_valid.source
    );
    assert_eq!(prog.rows(false), raw_ssa, "raw SSA must stay immutable");

    // Contrary: or eax, 0x100; movzx eax, al; ret — bit 8 is known-one, never drop & 0xff.
    let neg = elf64(&[0x89, 0xf8, 0x0d, 0, 1, 0, 0, 0x0f, 0xb6, 0xc0, 0xc3]);
    let neg_rep = Image::parse(&neg).unwrap().explain(None).unwrap();
    let Flow::Ready(neg_prog) = neg_rep.flow else {
        panic!("expected Ready");
    };
    let neg_c = neg_prog.c_valid(false).unwrap();
    assert!(neg_c.source.contains("& 0xffu"), "{}", neg_c.source);
}

#[test]
fn known_bits_lane_helper_checks_preservation() {
    let cur = KnownBits::unknown(BitWidth::B64);
    let byte = KnownBits::constant(0xab, BitWidth::B8);
    let w_al = KnownBits::apply_write_lane(cur, RegLane::Low8, byte);
    assert_eq!(w_al.one, 0xab);
    assert_eq!(w_al.zero, 0x54);
    assert!(!w_al.is_zero_in_high_bits(BitWidth::B32));

    let w_eax = KnownBits::apply_write_lane(cur, RegLane::Low32, KnownBits::unknown(BitWidth::B32));
    assert!(w_eax.is_zero_in_high_bits(BitWidth::B32));
}

#[test]
fn ror64_imm_ucomisd_sete_test_ah_multibyte_nop_and_unclosed_rsp() {
    // ror rax, 13; ret (with mov rax, rdi first)
    let ror = elf64(&[0x48, 0x89, 0xf8, 0x48, 0xc1, 0xc8, 0x0d, 0xc3]);
    let ror_rep = Image::parse(&ror).unwrap().explain(None).unwrap();
    ror_rep.verify_sources(&ror).unwrap();
    assert!(matches!(ror_rep.flow, Flow::Ready(_)));

    // ror rax, 13; je +2; ret — rotate must NOT define ZF!
    let ror_je = elf64(&[
        0x48, 0x89, 0xf8, 0x48, 0xc1, 0xc8, 0x0d, 0x74, 0x01, 0xc3, 0xc3,
    ]);
    let ror_je_rep = Image::parse(&ror_je).unwrap().explain(None).unwrap();
    assert!(matches!(ror_je_rep.flow, Flow::Partial(_)));

    // ucomisd xmm0, xmm1; sete al; movzx eax, al; ret
    let uc = elf64(&[
        0x66, 0x0f, 0x2e, 0xc1, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
    ]);
    let uc_rep = Image::parse(&uc).unwrap().explain(None).unwrap();
    uc_rep.verify_sources(&uc).unwrap();
    let Flow::Ready(uc_prog) = uc_rep.flow else {
        panic!("expected Ready for ucomisd; sete: {:?}", uc_rep.flow);
    };
    let uc_c = uc_prog.c_valid(false).unwrap();
    assert!(uc_c.source.contains("is_unordered"), "{}", uc_c.source);

    // test ah, 0x40; sete al; movzx eax, al; ret
    let tah = elf64(&[
        0x48, 0x89, 0xf8, 0xf6, 0xc4, 0x40, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
    ]);
    let tah_rep = Image::parse(&tah).unwrap().explain(None).unwrap();
    tah_rep.verify_sources(&tah).unwrap();
    assert!(matches!(tah_rep.flow, Flow::Ready(_)));

    // nop dword ptr [rax+0]; mov eax, edi; ret
    let mnop = elf64(&[0x0f, 0x1f, 0x40, 0x00, 0x89, 0xf8, 0xc3]);
    let mnop_rep = Image::parse(&mnop).unwrap().explain(None).unwrap();
    mnop_rep.verify_sources(&mnop).unwrap();
    assert!(matches!(mnop_rep.flow, Flow::Ready(_)));

    // Unclosed [rsp+0x18] load: must stop with UnknownStack and zero post-stop trace steps!
    let unclosed = elf64(&[0x48, 0x8b, 0x44, 0x24, 0x18, 0x48, 0x83, 0xc0, 0x01, 0xc3]);
    let unc_rep = Image::parse(&unclosed).unwrap().explain(None).unwrap();
    let t = &unc_rep.traces[&0x40_1000];
    assert_eq!(t.steps.len(), 1);
    assert_eq!(t.steps[0].raw, Op::Opaque(Stop::UnknownStack));
    assert!(t.skipped > 0);
    assert!(matches!(unc_rep.flow, Flow::Partial(_)));

    // Unclosed movsd xmm0, [rsp+0x10]: must also emit UnknownStack.
    let unclosed_sd = elf64(&[0xf2, 0x0f, 0x10, 0x44, 0x24, 0x10, 0xc3]);
    let unc_sd_rep = Image::parse(&unclosed_sd).unwrap().explain(None).unwrap();
    assert_eq!(
        unc_sd_rep.traces[&0x40_1000].steps[0].raw,
        Op::Opaque(Stop::UnknownStack)
    );
}

#[test]
fn static_ro_qword_table_accepts_rodata_and_rejects_rw_data() {
    let table = 0x0123_4567_89ab_cdefu64.to_le_bytes();
    // mov rax, qword ptr [rdi*8 + 0x402000]; ret
    let code = [0x48, 0x8b, 0x04, 0xfd, 0x00, 0x20, 0x40, 0x00, 0xc3];

    let ro = elf64_with_data(&code, &table, true);
    let ro_rep = Image::parse(&ro).unwrap().explain(None).unwrap();
    ro_rep.verify_sources(&ro).unwrap();
    assert!(matches!(
        ro_rep.traces[&0x40_1000].steps[0].raw,
        Op::StaticTableQword {
            table_va: 0x40_2000,
            ..
        }
    ));
    assert!(matches!(ro_rep.flow, Flow::Ready(_)));

    let rw = elf64_with_data(&code, &table, false);
    let rw_rep = Image::parse(&rw).unwrap().explain(None).unwrap();
    assert!(!matches!(
        rw_rep.traces[&0x40_1000].steps[0].raw,
        Op::StaticTableQword { .. }
    ));
    assert!(matches!(rw_rep.flow, Flow::Partial(_)));
}

#[test]
fn m1_program_validate_rejects_forged_lane_rotate_and_scaled_index() {
    use revium_analysis::semantics::Program;

    let make = |expr_json: serde_json::Value| -> Program {
        serde_json::from_value(serde_json::json!({
            "call": null,
            "nodes": [{
                "marker": null,
                "start": 0x40_1000u64,
                "dominators": [0x40_1000u64],
                "phis": [],
                "body": [{
                    "output": { "id": 0, "ty": "Wide64", "slot": 0 },
                    "source": { "va": 0x40_1000u64, "file": 0x1000u64, "len": 4 },
                    "expr": expr_json,
                }],
                "exit": { "Return": { "Def": 0 } },
                "end": { "va": 0x40_1004u64, "file": 0x1004u64, "len": 1 },
            }],
        }))
        .unwrap()
    };
    let bad_ops = [
        serde_json::json!({
            "InsertLane64": {
                "dst": { "Input": 0 },
                "src": { "Input": 6 },
                "dst_shift": 64,
                "src_shift": 0,
                "bits": 8,
            }
        }),
        serde_json::json!({
            "InsertLane64": {
                "dst": { "Input": 0 },
                "src": { "Input": 6 },
                "dst_shift": 0,
                "src_shift": 0,
                "bits": 64,
            }
        }),
        serde_json::json!({ "RotateLeftImm64": [{ "Input": 0 }, 64] }),
        serde_json::json!({ "RotateRightImm64": [{ "Input": 0 }, 64] }),
        serde_json::json!({ "ScaledIndex64": [{ "Input": 6 }, 3, 0] }),
    ];
    for expr in bad_ops {
        assert!(
            make(expr.clone()).validate().is_err(),
            "expected validate() error for {expr}"
        );
    }
}

#[test]
fn m2_loop_float_bin_field_with_unverified_call_fails_closed() {
    // 0: sub rsp, 8 (48 83 ec 08) [4]
    // 4: loop: addsd xmm0, qword ptr [rdi+8] (f2 0f 58 47 08) [5]
    // 9: call callee (+7 -> 21) (e8 07 00 00 00) [5]
    // 14: sub ebx, 1 (83 eb 01) [3]
    // 17: jne loop (-15 -> 4) (75 f1) [2]
    // 19: add rsp, 8 (48 83 c4 08) [4]
    // 23: ret (c3) [1]
    // 24: callee: mov [rdi+8], eax (89 47 08) [3]; ret (c3) [1]
    let bytes = elf64(&[
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0xf2, 0x0f, 0x58, 0x47, 0x08, // addsd xmm0, [rdi+8]
        0xe8, 0x0a, 0x00, 0x00, 0x00, // call +10 -> 24
        0x83, 0xeb, 0x01, // sub ebx, 1
        0x75, 0xf1, // jne 4
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0xc3, // ret
        0x89, 0x47, 0x08, // mov [rdi+8], eax (unverified memory write)
        0xc3, // ret
    ]);
    let rep = Image::parse(&bytes).unwrap().explain(None).unwrap();
    assert!(
        matches!(rep.flow, Flow::Partial(_)),
        "loop FloatBinField with unverified call must stay Partial, got {:?}",
        rep.flow
    );
}

#[test]
fn m3_float_bin_field_is_never_sunk_past_store() {
    // addsd xmm0, qword ptr [rdi]; movsd qword ptr [rdi], xmm1; addsd xmm0, xmm2; ret
    let bytes = elf64(&[
        0xf2, 0x0f, 0x58, 0x07, // addsd xmm0, [rdi]
        0xf2, 0x0f, 0x11, 0x0f, // movsd [rdi], xmm1
        0xf2, 0x0f, 0x58, 0xc2, // addsd xmm0, xmm2
        0xc3, // ret
    ]);
    let rep = Image::parse(&bytes).unwrap().explain(None).unwrap();
    rep.verify_sources(&bytes).unwrap();
    let Flow::Ready(prog) = rep.flow else {
        panic!("expected Ready: {:?}", rep.flow);
    };
    let lines = prog.c_like(false).unwrap();
    let joined = lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let read_pos = joined
        .find("read_f64(")
        .unwrap_or_else(|| panic!("missing read_f64 in:\n{joined}"));
    let store_pos = joined
        .find("store_f64(")
        .unwrap_or_else(|| panic!("missing store_f64 in:\n{joined}"));
    assert!(
        read_pos < store_pos,
        "read_f64 must precede store_f64 (no sinking past store):\n{joined}"
    );
}
