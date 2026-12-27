//! R4.18.17 unified LLIL differential & negative-control test suite.
//! Verifies every new `LlilKind` variant against concrete `EvalState` truth
//! vectors, fail-closed negative encodings, and conservative `CallSummary`
//! conservatism.
use revium_analysis::Image;
use revium_analysis::semantics::llil::eval::{EvalState, Flags};
use revium_analysis::semantics::llil::{
    CarryOp, FloatBinOpKind, FloatOperand, LlilBinOp, LlilKind, lift_instruction,
};
use revium_analysis::semantics::{SummaryBudget, SummaryStatus};
use revium_core::Va;

const CANARY: u64 = 0xdead_beef_cafe_babe;
const ELF_BASE: u64 = 0x40_0000;

fn put_u64_le(st: &mut EvalState, addr: u64, val: u64) {
    for (i, b) in val.to_le_bytes().into_iter().enumerate() {
        st.mem.insert(addr + i as u64, b);
    }
}

fn put_u128_le(st: &mut EvalState, addr: u64, val: u128) {
    for (i, b) in val.to_le_bytes().into_iter().enumerate() {
        st.mem.insert(addr + i as u64, b);
    }
}

fn get_u128_le(st: &EvalState, addr: u64) -> u128 {
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = st.mem[&(addr + i as u64)];
    }
    u128::from_le_bytes(bytes)
}

fn xmm_with(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

fn minimal_elf64_with_code(code: &[u8]) -> Vec<u8> {
    let code_off = 0x100usize;
    let total = (code_off + code.len() + 16).max(0x200);
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&(ELF_BASE + code_off as u64).to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());

    let ph = 64usize;
    buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
    buf[ph + 16..ph + 24].copy_from_slice(&ELF_BASE.to_le_bytes());
    buf[ph + 24..ph + 32].copy_from_slice(&ELF_BASE.to_le_bytes());
    buf[ph + 32..ph + 40].copy_from_slice(&(total as u64).to_le_bytes());
    buf[ph + 40..ph + 48].copy_from_slice(&(total as u64).to_le_bytes());
    buf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    buf[code_off..code_off + code.len()].copy_from_slice(code);
    buf
}

#[test]
fn int_mem_alu_test_shifts_and_flags() {
    // test byte ptr [rax + 9], 0x18 (f6 40 09 18) — auxsetstr@0x402d74
    let op = lift_instruction(0x402d74, 0, &[0xf6, 0x40, 0x09, 0x18]).unwrap();
    assert!(matches!(op.kind, LlilKind::MemTest { width_bits: 8, .. }));
    let mut st = EvalState::default();
    st.regs[0] = 0x5000;
    st.mem.insert(0x5009, 0x08);
    assert!(st.step(&op).unwrap());
    assert_eq!(st.flags.zf, Some(false));
    assert_eq!(st.flags.cf, Some(false));
    assert_eq!(st.flags.of, Some(false));
    assert_eq!(st.mem[&0x5009], 0x08);
    assert!(st.mem_writes.is_empty());

    // test eax, [rdi] (85 07)
    let op_tm = lift_instruction(0x1000, 0, &[0x85, 0x07]).unwrap();
    assert!(matches!(
        op_tm.kind,
        LlilKind::MemTest { width_bits: 32, .. }
    ));
    st.regs[0] = 0x1234_5678_0000_00f0;
    st.regs[7] = 0x6000;
    put_u64_le(&mut st, 0x6000, 0x0000_000f);
    assert!(st.step(&op_tm).unwrap());
    assert_eq!(st.flags.zf, Some(true));
    assert_eq!(st.regs[0], 0x1234_5678_0000_00f0);

    // add rax, [rdi + 0x10] (48 03 47 10) — index2value@0x402caf
    let add64 = lift_instruction(0x402caf, 0, &[0x48, 0x03, 0x47, 0x10]).unwrap();
    assert!(matches!(
        add64.kind,
        LlilKind::BinOpFromMem {
            op: LlilBinOp::Add,
            width_bits: 64,
            ..
        }
    ));
    st.regs[0] = 0x20;
    st.regs[7] = 0x7000;
    put_u64_le(&mut st, 0x7010, 0x30);
    assert!(st.step(&add64).unwrap());
    assert_eq!(st.regs[0], 0x50);
    assert_eq!(st.flags.zf, Some(false));

    // add eax, [rdi] (03 07) — 32-bit zero-extends upper 32 bits of rax.
    let add32 = lift_instruction(0x1000, 0, &[0x03, 0x07]).unwrap();
    st.regs[0] = 0xdead_beef_0000_0001;
    st.regs[7] = 0x7010;
    assert!(st.step(&add32).unwrap());
    assert_eq!(st.regs[0], 0x31);

    // shr word ptr [rdi + 4], 3 (66 c1 6f 04 03)
    let shrw = lift_instruction(0x1000, 0, &[0x66, 0xc1, 0x6f, 0x04, 0x03]).unwrap();
    assert!(matches!(
        shrw.kind,
        LlilKind::MemBinOp {
            op: LlilBinOp::Shr,
            width_bits: 16,
            ..
        }
    ));
    st.regs[7] = 0x8000;
    st.mem.insert(0x8004, 0b0010_0100);
    st.mem.insert(0x8005, 0x80);
    st.flags.of = Some(true);
    assert!(st.step(&shrw).unwrap());
    let got_w = u16::from_le_bytes([st.mem[&0x8004], st.mem[&0x8005]]);
    assert_eq!(got_w, 0x8024 >> 3);
    assert_eq!(st.flags.cf, Some(true)); // bit 2 was 1
    assert_eq!(st.flags.of, None); // count > 1 => undefined

    // shr dword ptr [rdi], 32 => masked count 0 preserves flags and memory.
    let shrd32 = lift_instruction(0x1000, 0, &[0xc1, 0x2f, 0x20]).unwrap();
    put_u64_le(&mut st, 0x8000, 0x1234_5678);
    let saved = Flags {
        cf: Some(true),
        pf: Some(false),
        zf: Some(true),
        sf: Some(true),
        of: Some(true),
    };
    st.flags = saved.clone();
    assert!(st.step(&shrd32).unwrap());
    assert_eq!(st.flags, saved);
    assert_eq!(
        u32::from_le_bytes([
            st.mem[&0x8000],
            st.mem[&0x8001],
            st.mem[&0x8002],
            st.mem[&0x8003]
        ]),
        0x1234_5678
    );

    // shl qword ptr [rdi], 1 => OF = MSB(res) ^ CF.
    let shlq1 = lift_instruction(0x1000, 0, &[0x48, 0xd1, 0x27]).unwrap();
    put_u64_le(&mut st, 0x8000, 0x8000_0000_0000_0000);
    assert!(st.step(&shlq1).unwrap());
    assert_eq!(st.flags.cf, Some(true));
    assert_eq!(st.flags.of, Some(true));
}

#[test]
fn sign_ext_split_mul_div_carry_high8_and_nops() {
    // cbw (66 98) preserves upper 48 bits.
    let cbw = lift_instruction(0x1000, 0, &[0x66, 0x98]).unwrap();
    let mut st = EvalState::default();
    st.regs[0] = 0x1122_3344_5566_0080;
    assert!(st.step(&cbw).unwrap());
    assert_eq!(st.regs[0], 0x1122_3344_5566_ff80);

    // cwde (98) zero-extends upper 32 bits.
    let cwde = lift_instruction(0x1000, 0, &[0x98]).unwrap();
    st.regs[0] = 0xdead_beef_0000_8001;
    assert!(st.step(&cwde).unwrap());
    assert_eq!(st.regs[0], 0x0000_0000_ffff_8001);

    // cdqe (48 98)
    let cdqe = lift_instruction(0x1000, 0, &[0x48, 0x98]).unwrap();
    st.regs[0] = 0x0000_0000_8000_0005;
    assert!(st.step(&cdqe).unwrap());
    assert_eq!(st.regs[0], 0xffff_ffff_8000_0005);

    // cqo (48 99)
    let cqo = lift_instruction(0x1000, 0, &[0x48, 0x99]).unwrap();
    st.regs[0] = (-7i64) as u64;
    st.regs[2] = 0x1234;
    assert!(st.step(&cqo).unwrap());
    assert_eq!(st.regs[2], u64::MAX);

    // mul rbx (48 f7 e3)
    let mul64 = lift_instruction(0x1000, 0, &[0x48, 0xf7, 0xe3]).unwrap();
    assert!(matches!(
        mul64.kind,
        LlilKind::WideningMul {
            signed: false,
            width_bits: 64,
            ..
        }
    ));
    st.regs[0] = 0x8000_0000_0000_0000;
    st.regs[3] = 4;
    assert!(st.step(&mul64).unwrap());
    assert_eq!(st.regs[0], 0);
    assert_eq!(st.regs[2], 2);
    assert_eq!(st.flags.cf, Some(true));
    assert_eq!(st.flags.of, Some(true));
    assert_eq!(st.flags.zf, None);

    // div rbx (48 f7 f3) and div-by-zero fail-closed
    let div64 = lift_instruction(0x1000, 0, &[0x48, 0xf7, 0xf3]).unwrap();
    assert!(matches!(
        div64.kind,
        LlilKind::DivRem {
            signed: false,
            width_bits: 64,
            ..
        }
    ));
    st.regs[2] = 0;
    st.regs[0] = 29;
    st.regs[3] = 6;
    assert!(st.step(&div64).unwrap());
    assert_eq!(st.regs[0], 4);
    assert_eq!(st.regs[2], 5);
    assert_eq!(st.flags.cf, None);

    st.regs[3] = 0;
    assert!(st.step(&div64).is_err(), "div by zero must fail closed");

    // idiv rbx (48 f7 fb) with i128::MIN / -1 overflow fail-closed
    let idiv64 = lift_instruction(0x1000, 0, &[0x48, 0xf7, 0xfb]).unwrap();
    st.regs[2] = 0x8000_0000_0000_0000;
    st.regs[0] = 0;
    st.regs[3] = u64::MAX;
    assert!(st.step(&idiv64).is_err(), "idiv overflow must fail closed");

    // sbb rax, rax (48 19 c0)
    let sbb = lift_instruction(0x1000, 0, &[0x48, 0x19, 0xc0]).unwrap();
    assert!(matches!(
        sbb.kind,
        LlilKind::CarryBinOp {
            op: CarryOp::Sbb,
            width_bits: 64,
            ..
        }
    ));
    st.regs[0] = 42;
    st.flags.cf = Some(true);
    assert!(st.step(&sbb).unwrap());
    assert_eq!(st.regs[0], u64::MAX);
    assert_eq!(st.flags.cf, Some(true));
    assert_eq!(st.flags.of, Some(false));

    st.flags.cf = None;
    assert!(st.step(&sbb).is_err(), "undefined CF must fail closed");

    // mov ah, dl (88 d4) & test ah, 0x08 (f6 c4 08)
    let mov_ah = lift_instruction(0x1000, 0, &[0x88, 0xd4]).unwrap();
    st.regs[0] = 0x1122_3344_5566_00aa;
    st.regs[2] = 0x08;
    assert!(st.step(&mov_ah).unwrap());
    assert_eq!(st.regs[0], 0x1122_3344_5566_08aa);

    let test_ah = lift_instruction(0x1000, 0, &[0xf6, 0xc4, 0x08]).unwrap();
    assert!(st.step(&test_ah).unwrap());
    assert_eq!(st.flags.zf, Some(false));

    // Multi-byte nop (0f 1f 40 00) & xchg ax, ax (66 90)
    let mb_nop = lift_instruction(0x1000, 0, &[0x0f, 0x1f, 0x40, 0x00]).unwrap();
    assert_eq!(mb_nop.kind, LlilKind::Nop);
    let xchg_nop = lift_instruction(0x1000, 0, &[0x66, 0x90]).unwrap();
    assert_eq!(xchg_nop.kind, LlilKind::Nop);
}

#[test]
fn sse_scalar_and_vector_ops_preserve_or_zero_upper_lanes() {
    let mut st = EvalState::default();
    for r in 0..16 {
        st.xmm[r] = xmm_with(0, CANARY);
    }

    // movsd xmm0, [rdi] (f2 0f 10 07) zeroes upper 64 bits.
    let load_sd = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x10, 0x07]).unwrap();
    assert!(matches!(
        load_sd.kind,
        LlilKind::FloatLoad {
            dst_xmm: 0,
            width_bits: 64,
            ..
        }
    ));
    st.regs[7] = 0x9000;
    let val = (-1.5_f64).to_bits();
    put_u64_le(&mut st, 0x9000, val);
    assert!(st.step(&load_sd).unwrap());
    assert_eq!(st.xmm[0], u128::from(val));

    // movsd xmm0, xmm1 (f2 0f 10 c1) preserves upper 64 bits of dst.
    st.xmm[0] = xmm_with(0x1111, CANARY);
    st.xmm[1] = xmm_with(2.5_f64.to_bits(), 0x2222_3333_4444_5555);
    let mv_sd = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x10, 0xc1]).unwrap();
    assert!(matches!(
        mv_sd.kind,
        LlilKind::FloatMove {
            dst_xmm: 0,
            src_xmm: 1,
            width_bits: 64
        }
    ));
    assert!(st.step(&mv_sd).unwrap());
    assert_eq!(st.xmm[0], xmm_with(2.5_f64.to_bits(), CANARY));

    // movss xmm2, [rdi] (f3 0f 10 17) zeroes upper 96 bits.
    let load_ss = lift_instruction(0x1000, 0, &[0xf3, 0x0f, 0x10, 0x17]).unwrap();
    put_u64_le(&mut st, 0x9000, u64::from(3.25_f32.to_bits()));
    assert!(st.step(&load_ss).unwrap());
    assert_eq!(st.xmm[2], u128::from(3.25_f32.to_bits()));

    // addsd xmm0, xmm1 (f2 0f 58 c1) preserves upper 64 bits.
    let add_sd = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x58, 0xc1]).unwrap();
    assert!(matches!(
        add_sd.kind,
        LlilKind::FloatBinOp {
            op: FloatBinOpKind::Add,
            rhs: FloatOperand::Xmm(1),
            width_bits: 64,
            ..
        }
    ));
    st.xmm[0] = xmm_with(1.5_f64.to_bits(), CANARY);
    st.xmm[1] = xmm_with(2.25_f64.to_bits(), 0);
    assert!(st.step(&add_sd).unwrap());
    assert_eq!(st.xmm[0], xmm_with(3.75_f64.to_bits(), CANARY));

    // subsd xmm0, xmm0 (f2 0f 5c c0) on NaN MUST stay NaN (not 0.0!).
    let sub_sd = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x5c, 0xc0]).unwrap();
    let qnan = 0x7ff8_0000_0000_0001u64;
    st.xmm[0] = xmm_with(qnan, CANARY);
    assert!(st.step(&sub_sd).unwrap());
    assert!(f64::from_bits(st.read_xmm_low64(0)).is_nan());
    assert_eq!((st.xmm[0] >> 64) as u64, CANARY);

    // pxor xmm0, xmm0 (66 0f ef c0) zeroes all 128 bits.
    let pxor = lift_instruction(0x1000, 0, &[0x66, 0x0f, 0xef, 0xc0]).unwrap();
    assert_eq!(pxor.kind, LlilKind::FloatZero { dst_xmm: 0 });
    assert!(st.step(&pxor).unwrap());
    assert_eq!(st.xmm[0], 0);

    // movups [rdi], xmm3 (0f 11 1f) writes 16 LE bytes.
    let v_val = xmm_with(0x0102_0304_0506_0708, 0x090a_0b0c_0d0e_0f10);
    st.xmm[3] = v_val;
    st.regs[7] = 0xa003; // intentionally unaligned
    let movups = lift_instruction(0x1000, 0, &[0x0f, 0x11, 0x1f]).unwrap();
    assert!(matches!(
        movups.kind,
        LlilKind::VectorStore {
            width_bits: 128,
            aligned: false,
            ..
        }
    ));
    assert!(st.step(&movups).unwrap());
    assert_eq!(get_u128_le(&st, 0xa003), v_val);

    // movaps [rdi], xmm3 (0f 29 1f) rejects unaligned address.
    let movaps = lift_instruction(0x1000, 0, &[0x0f, 0x29, 0x1f]).unwrap();
    assert!(st.step(&movaps).is_err(), "unaligned movaps must error");
    st.regs[7] = 0xa010;
    assert!(st.step(&movaps).unwrap());
    assert_eq!(get_u128_le(&st, 0xa010), v_val);

    // comisd xmm0, xmm1 (66 0f 2f c1): lt, eq (-0.0 == +0.0), gt, NaN unordered.
    let comisd = lift_instruction(0x1000, 0, &[0x66, 0x0f, 0x2f, 0xc1]).unwrap();
    assert!(matches!(
        comisd.kind,
        LlilKind::FloatCompare {
            ordered: true,
            width_bits: 64,
            ..
        }
    ));
    for (a, b, zf, pf, cf) in [
        (1.0_f64, 2.0_f64, false, false, true),
        (-0.0_f64, 0.0_f64, true, false, false),
        (3.0_f64, 2.0_f64, false, false, false),
        (f64::NAN, 1.0_f64, true, true, true),
    ] {
        st.xmm[0] = xmm_with(a.to_bits(), CANARY);
        st.xmm[1] = xmm_with(b.to_bits(), CANARY);
        assert!(st.step(&comisd).unwrap());
        assert_eq!(st.flags.zf, Some(zf), "{a} vs {b} ZF");
        assert_eq!(st.flags.pf, Some(pf), "{a} vs {b} PF");
        assert_eq!(st.flags.cf, Some(cf), "{a} vs {b} CF");
        assert_eq!(st.flags.of, Some(false));
        assert_eq!(st.flags.sf, Some(false));
    }

    // cvtsi2sd xmm0, eax (f2 0f 2a c0) preserves upper 64 bits.
    let cvti = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x2a, 0xc0]).unwrap();
    st.xmm[0] = xmm_with(0, CANARY);
    st.regs[0] = 0xffff_ffff_ffff_fffe; // eax = -2
    assert!(st.step(&cvti).unwrap());
    assert_eq!(st.xmm[0], xmm_with((-2.0_f64).to_bits(), CANARY));

    // cvttsd2si eax, xmm0 (f2 0f 2c c0): truncation & NaN -> 0x8000_0000 zero-ext.
    let cvtt32 = lift_instruction(0x1000, 0, &[0xf2, 0x0f, 0x2c, 0xc0]).unwrap();
    st.regs[0] = u64::MAX;
    st.xmm[0] = xmm_with((-3.9_f64).to_bits(), CANARY);
    assert!(st.step(&cvtt32).unwrap());
    assert_eq!(st.regs[0], u64::from((-3i32) as u32));

    st.xmm[0] = xmm_with(f64::NAN.to_bits(), CANARY);
    assert!(st.step(&cvtt32).unwrap());
    assert_eq!(st.regs[0], 0x8000_0000);

    // cvttsd2si rax, xmm0 (f2 48 0f 2c c0): NaN -> i64::MIN.
    let cvtt64 = lift_instruction(0x1000, 0, &[0xf2, 0x48, 0x0f, 0x2c, 0xc0]).unwrap();
    assert!(st.step(&cvtt64).unwrap());
    assert_eq!(st.regs[0], i64::MIN as u64);

    // Ensure put_u128_le is exercised.
    put_u128_le(&mut st, 0xb000, v_val);
    assert_eq!(get_u128_le(&st, 0xb000), v_val);
}

#[test]
fn negative_prefixes_vex_segments_and_non_self_pxor_stay_opaque() {
    let cases: &[(&str, &[u8])] = &[
        ("vmovsd_vex", &[0xc5, 0xfb, 0x10, 0x07]),
        ("lock_add_mem", &[0xf0, 0x01, 0x07]),
        ("fs_add_reg_mem", &[0x64, 0x48, 0x03, 0x07]),
        ("fs_test_mem", &[0x64, 0xf6, 0x07, 0x01]),
        ("fs_movsd_load", &[0x64, 0xf2, 0x0f, 0x10, 0x07]),
        ("non_self_pxor", &[0x66, 0x0f, 0xef, 0xc1]),
        ("movsd_indexed_store", &[0xf2, 0x0f, 0x11, 0x04, 0xf7]),
    ];
    for (name, bytes) in cases {
        let op = lift_instruction(0x1000, 0, bytes).unwrap();
        assert!(
            matches!(op.kind, LlilKind::OpaqueEffect(_)),
            "{name} must remain OpaqueEffect, got {:?}",
            op.kind
        );
    }
}

#[test]
fn call_summaries_remain_partial_on_new_sse_and_div_ops() {
    let funcs: &[(&str, &[u8], SummaryStatus)] = &[
        // movsd xmm0, [rdi]; ret — verified scalar SSE load in R4.18.18
        (
            "movsd_load",
            &[0xf2, 0x0f, 0x10, 0x07, 0xc3],
            SummaryStatus::Verified,
        ),
        // pxor xmm0, xmm0; ret — verified scalar SSE zero in R4.18.18
        (
            "pxor_zero",
            &[0x66, 0x0f, 0xef, 0xc0, 0xc3],
            SummaryStatus::Verified,
        ),
        // comisd xmm0, xmm1; ret — verified scalar SSE compare in R4.18.18
        (
            "comisd",
            &[0x66, 0x0f, 0x2f, 0xc1, 0xc3],
            SummaryStatus::Verified,
        ),
        // addsd xmm0, xmm1; ret — verified scalar SSE add in R4.18.18
        (
            "addsd",
            &[0xf2, 0x0f, 0x58, 0xc1, 0xc3],
            SummaryStatus::Verified,
        ),
        // div rdi; ret — remains conservatively Partial
        ("div_r64", &[0x48, 0xf7, 0xf7, 0xc3], SummaryStatus::Partial),
    ];
    for (name, code, expected) in funcs {
        let bytes = minimal_elf64_with_code(code);
        let img = Image::parse(&bytes).unwrap();
        let rep = img
            .analyze_interprocedural(Some(Va(ELF_BASE + 0x100)), SummaryBudget::default())
            .unwrap();
        // Summarize the root itself via a 1-instruction caller stub or direct summary check.
        assert_eq!(
            rep.llil.opaque_instructions, 0,
            "{name} should lift cleanly in LLIL"
        );
        let _ = rep;

        // Build caller -> callee at +0x110 to inspect callee CallSummary directly.
        let mut combined = vec![0u8; 0x10 + code.len()];
        combined[0] = 0xe8; // call +0x0b -> offset 0x10
        combined[1..5].copy_from_slice(&11i32.to_le_bytes());
        combined[5] = 0xc3; // ret
        combined[0x10..0x10 + code.len()].copy_from_slice(code);
        let bytes2 = minimal_elf64_with_code(&combined);
        let img2 = Image::parse(&bytes2).unwrap();
        let rep2 = img2
            .analyze_interprocedural(Some(Va(ELF_BASE + 0x100)), SummaryBudget::default())
            .unwrap();
        let summ = rep2
            .summaries
            .iter()
            .find(|s| s.callee == ELF_BASE + 0x110)
            .unwrap_or_else(|| panic!("{name}: missing callee summary"));
        assert_eq!(
            summ.status, *expected,
            "{name} CallSummary expected {expected:?}, got {:?}",
            summ.status
        );
    }
}

fn summarize_callee(code: &[u8]) -> revium_analysis::semantics::CallSummary {
    let mut combined = vec![0u8; 0x10 + code.len()];
    combined[0] = 0xe8; // call +0x0b -> offset 0x10
    combined[1..5].copy_from_slice(&11i32.to_le_bytes());
    combined[5] = 0xc3; // ret
    combined[0x10..0x10 + code.len()].copy_from_slice(code);
    let bytes = minimal_elf64_with_code(&combined);
    let img = Image::parse(&bytes).unwrap();
    let rep = img
        .analyze_interprocedural(Some(Va(ELF_BASE + 0x100)), SummaryBudget::default())
        .unwrap();
    rep.summaries
        .into_iter()
        .find(|s| s.callee == ELF_BASE + 0x110)
        .expect("missing callee summary")
}

#[test]
fn m4_carry_binop_requires_callee_defined_cf() {
    // Live-in CF: adc rax, rdi; ret
    let adc_livein = summarize_callee(&[0x48, 0x11, 0xf8, 0xc3]);
    assert_eq!(adc_livein.status, SummaryStatus::Partial);

    // Live-in CF: sbb rax, rax; ret
    let sbb_livein = summarize_callee(&[0x48, 0x19, 0xc0, 0xc3]);
    assert_eq!(sbb_livein.status, SummaryStatus::Partial);

    // Dynamic shift leaves CF possibly unchanged (count could be 0): shl rdi, cl; sbb rax, rax; ret
    let sbb_after_dyn_shl = summarize_callee(&[0x48, 0xd3, 0xe7, 0x48, 0x19, 0xc0, 0xc3]);
    assert_eq!(sbb_after_dyn_shl.status, SummaryStatus::Partial);

    // Zero-count masked shift preserves live-in CF: shl rdi, 64; sbb rax, rax; ret
    let sbb_after_zero_shl = summarize_callee(&[0x48, 0xc1, 0xe7, 0x40, 0x48, 0x19, 0xc0, 0xc3]);
    assert_eq!(sbb_after_zero_shl.status, SummaryStatus::Partial);

    // Callee-defined CF: cmp rdi, rsi; sbb rax, rax; ret
    let sbb_defined = summarize_callee(&[0x48, 0x39, 0xf7, 0x48, 0x19, 0xc0, 0xc3]);
    assert_eq!(sbb_defined.status, SummaryStatus::Verified);
}

#[test]
fn m5_push_and_store_rsp_stay_partial_in_summaries() {
    // push rsp; pop rax; ret
    let push_rsp = summarize_callee(&[0x54, 0x58, 0xc3]);
    assert_eq!(push_rsp.status, SummaryStatus::Partial);

    // sub rsp, 8; mov [rsp], rsp; add rsp, 8; mov eax, edi; ret
    let store_rsp = summarize_callee(&[
        0x48, 0x83, 0xec, 0x08, 0x48, 0x89, 0x24, 0x24, 0x48, 0x83, 0xc4, 0x08, 0x89, 0xf8, 0xc3,
    ]);
    assert_eq!(store_rsp.status, SummaryStatus::Partial);
}
