#[path = "../../revium-analysis/tests/support/mod.rs"]
pub mod support;

use revium_analysis::semantics::{ANALYSIS_VERSION, Report};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const ELF_BASE: u64 = 0x40_0000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;
const ELF_PLT_VA: u64 = ELF_BASE + 0x1100;
const ELF_GOT_VA: u64 = ELF_BASE + 0x2000;
const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_VA: u64 = PE_BASE + 0x1000;
const PE_IAT_SLOT_VA: u64 = PE_BASE + 0x2040;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_revium"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "command failed: {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn patch_rel32(code: &mut [u8], disp_at: usize, next_va: u64, target_va: u64) {
    let rel = i32::try_from(target_va as i64 - next_va as i64).unwrap();
    code[disp_at..disp_at + 4].copy_from_slice(&rel.to_le_bytes());
}

fn patch_call(code: &mut [u8], site: usize, target: usize) {
    patch_rel32(code, site + 1, (site + 5) as u64, target as u64);
}

fn write_fixture(dir: &Path, name: &str, pe: bool, code: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, support::preview::arithmetic(pe, code)).unwrap();
    path
}

fn parse_snapshot_and_root(db: &Path) -> (String, u64) {
    let show = ok(&[arg(db), "show"]);
    let snap = show
        .lines()
        .find_map(|l| l.strip_prefix("Snapshot "))
        .expect("missing Snapshot line")
        .trim()
        .to_owned();
    let explain: Value =
        serde_json::from_str(&ok(&[arg(db), "inspect", "explain", "--json"])).unwrap();
    (snap, explain["graph"]["root"].as_u64().unwrap())
}

fn abi_calls(explain: &Value) -> Vec<&Value> {
    explain["flow"]["Ready"]["nodes"]
        .as_array()
        .expect("expected Flow::Ready nodes")
        .iter()
        .flat_map(|n| n["body"].as_array().unwrap())
        .filter(|a| a["expr"].get("AbiCall").is_some())
        .collect()
}

/// Self-contained ELF64 with `.dynsym`/`.dynstr`/`.dynamic`/`.rela.plt`/`.plt.sec`/`.got.plt`
/// exporting `free@plt` (stub 0, GOT+0) and `realloc@plt` (stub 1, GOT+8).
fn build_elf64_plt_bridge(code: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x100);
    let shoff = 0x2600usize;
    let mut b = vec![0u8; shoff + 10 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 2), (58, 64), (60, 10), (62, 9)] {
        put16(&mut b, at, v);
    }
    for (i, fl, off, va, sz) in [
        (0, 5, 0x1000, ELF_TEXT_VA, 0x200),
        (1, 6, 0x2000, ELF_GOT_VA, 0x500),
    ] {
        let at = 64 + i * 56;
        put32(&mut b, at, 1);
        put32(&mut b, at + 4, fl);
        put64(&mut b, at + 8, off);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 32, sz);
        put64(&mut b, at + 40, sz);
        put64(&mut b, at + 48, 0x1000);
    }
    b[0x1000..0x1000 + code.len()].copy_from_slice(code);
    for i in 0..2usize {
        let (off, stub, slot) = (
            0x1100 + i * 16,
            ELF_PLT_VA + (i * 16) as u64,
            ELF_GOT_VA + (i * 8) as u64,
        );
        b[off..off + 6].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
        patch_rel32(&mut b, off + 6, stub + 10, slot);
    }
    let dynstr = b"\0free\0realloc\0libc.so.6\0entry_fn\0";
    b[0x2200..0x2200 + dynstr.len()].copy_from_slice(dynstr);
    for (idx, name_off) in [(1, 1), (2, 6), (3, 24)] {
        put32(&mut b, 0x2100 + idx * 24, name_off);
        b[0x2100 + idx * 24 + 4] = 0x12;
    }
    put16(&mut b, 0x2100 + 72 + 6, 1);
    put64(&mut b, 0x2100 + 72 + 8, ELF_TEXT_VA);
    put64(&mut b, 0x2100 + 72 + 16, code.len() as u64);
    for (i, sym) in [(0u64, 1u64), (1, 2)] {
        put64(&mut b, 0x2300 + (i as usize) * 24, ELF_GOT_VA + i * 8);
        put64(&mut b, 0x2308 + (i as usize) * 24, (sym << 32) | 7);
    }
    put64(&mut b, 0x2380, 1); // DT_NEEDED
    put64(&mut b, 0x2388, 14); // libc.so.6
    let shstr = b"\0.text\0.plt.sec\0.got.plt\0.dynsym\0.dynstr\0.rela.plt\0.dynamic\0.rela.dyn\0.shstrtab\0";
    b[0x2480..0x2480 + shstr.len()].copy_from_slice(shstr);
    type ShdrSpec = (u32, u32, u64, u64, u64, u64, u32, u32, u64);
    let secs: [ShdrSpec; 9] = [
        (1, 1, 6, ELF_TEXT_VA, 0x1000, code.len() as u64, 0, 0, 0),
        (7, 1, 6, ELF_PLT_VA, 0x1100, 0x20, 0, 0, 16),
        (16, 1, 3, ELF_GOT_VA, 0x2000, 0x18, 0, 0, 8),
        (25, 11, 2, ELF_BASE + 0x2100, 0x2100, 96, 5, 1, 24),
        (
            33,
            3,
            2,
            ELF_BASE + 0x2200,
            0x2200,
            dynstr.len() as u64,
            0,
            0,
            0,
        ),
        (41, 4, 2, ELF_BASE + 0x2300, 0x2300, 48, 4, 0, 24),
        (51, 6, 3, ELF_BASE + 0x2380, 0x2380, 32, 5, 0, 16),
        (60, 4, 2, ELF_BASE + 0x23c0, 0x23c0, 0, 4, 0, 24),
        (
            70,
            3,
            0,
            ELF_BASE + 0x2480,
            0x2480,
            shstr.len() as u64,
            0,
            0,
            0,
        ),
    ];
    for (i, (name, ty, fl, va, off, sz, link, info, ent)) in secs.into_iter().enumerate() {
        let at = shoff + (i + 1) * 64;
        put32(&mut b, at, name);
        put32(&mut b, at + 4, ty);
        put64(&mut b, at + 8, fl);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, off);
        put64(&mut b, at + 32, sz);
        put32(&mut b, at + 40, link);
        put32(&mut b, at + 44, info);
        put64(&mut b, at + 48, 8);
        put64(&mut b, at + 56, ent);
    }
    b
}

/// Self-contained PE32+ Win64 image with IAT import `kernel32.dll!GetTickCount` at `PE_IAT_SLOT_VA`.
fn build_pe32_iat_bridge(code: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x200);
    let mut b = vec![0u8; 0xc00];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    for (at, v) in [(0x84, 0x8664), (0x86, 2), (0x94, 0xf0), (0x96, 0x22)] {
        put16(&mut b, at, v);
    }
    let opt = 0x98;
    put16(&mut b, opt, 0x020b);
    put64(&mut b, opt + 24, PE_BASE);
    for (at, v) in [
        (16, 0x1000),
        (32, 0x1000),
        (36, 0x200),
        (56, 0x3000),
        (60, 0x200),
        (108, 16),
    ] {
        put32(&mut b, opt + at, v);
    }
    put32(&mut b, opt + 120, 0x2000);
    put32(&mut b, opt + 124, 40);
    for (i, name, rva, raw, ch) in [
        (0, &b".text"[..], 0x1000u32, 0x200u32, 0x6000_0020u32),
        (1, &b".rdata"[..], 0x2000, 0x600, 0x4000_0040),
    ] {
        let at = 0x188 + i * 40;
        b[at..at + name.len()].copy_from_slice(name);
        put32(&mut b, at + 8, 0x400);
        put32(&mut b, at + 12, rva);
        put32(&mut b, at + 16, 0x400);
        put32(&mut b, at + 20, raw);
        put32(&mut b, at + 36, ch);
    }
    b[0x200..0x200 + code.len()].copy_from_slice(code);
    put32(&mut b, 0x600, 0x2030);
    put32(&mut b, 0x60c, 0x2070);
    put32(&mut b, 0x610, 0x2040);
    put64(&mut b, 0x630, 0x2050);
    put64(&mut b, 0x640, 0x2050);
    b[0x652..0x65f].copy_from_slice(b"GetTickCount\0");
    b[0x670..0x67d].copy_from_slice(b"kernel32.dll\0");
    b
}

/// Branching ELF64 code calling `free@plt` on non-null and tail-jumping `realloc@plt` on null.
fn elf_plt_branch_code() -> (Vec<u8>, usize, usize) {
    let mut c = vec![0x48, 0x85, 0xff, 0x74, 0x08]; // test rdi, rdi; je +8
    let free_site = c.len();
    c.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0x31, 0xc0, 0xc3]); // call free@plt; xor eax, eax; ret
    let realloc_site = c.len();
    c.extend_from_slice(&[0xe9, 0, 0, 0, 0]); // jmp realloc@plt
    patch_rel32(
        &mut c,
        free_site + 1,
        ELF_TEXT_VA + free_site as u64 + 5,
        ELF_PLT_VA,
    );
    patch_rel32(
        &mut c,
        realloc_site + 1,
        ELF_TEXT_VA + realloc_site as u64 + 5,
        ELF_PLT_VA + 16,
    );
    (c, free_site, realloc_site)
}

#[test]
fn cli_elf64_plt_got_branch_call_and_tail_jump() {
    let dir = tempfile::tempdir().unwrap();
    let (code, free_site, realloc_site) = elf_plt_branch_code();
    let bytes = build_elf64_plt_bridge(&code);
    let path = dir.path().join("plt_bridge.elf");
    fs::write(&path, &bytes).unwrap();

    let raw = ok(&[arg(&path), "explain", "--json"]);
    let explain: Value = serde_json::from_str(&raw).unwrap();
    serde_json::from_str::<Report>(&raw)
        .unwrap()
        .verify_sources(&bytes)
        .unwrap();
    assert!(explain["flow"].get("Ready").is_some(), "{explain}");

    let calls = abi_calls(&explain);
    assert_eq!(calls.len(), 2, "{calls:?}");
    for (name, site, is_tail) in [("free", free_site, false), ("realloc", realloc_site, true)] {
        let a = calls
            .iter()
            .find(|c| c["expr"]["AbiCall"]["import_name"] == name)
            .unwrap_or_else(|| panic!("missing {name} AbiCall"));
        assert_eq!(a["expr"]["AbiCall"]["provenance"], "external_abi_import");
        assert_eq!(
            a["expr"]["AbiCall"]["tail"],
            if is_tail {
                Value::Bool(true)
            } else {
                Value::Null
            }
        );
        assert_eq!(a["source"]["va"], ELF_TEXT_VA + site as u64);
        assert_eq!(a["source"]["file"], 0x1000 + site as u64);
        assert_eq!(a["source"]["len"], 5);
    }

    let c_out = ok(&[arg(&path), "pseudocode", "--c-like"]);
    assert!(
        c_out.contains("free(")
            && c_out.contains("realloc(")
            && c_out.contains("/* external_abi_import */"),
        "{c_out}"
    );
}

#[test]
fn cli_pe32_win64_iat_callee_saved_and_volatile_clobber_control() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = vec![
        0x53, 0x56, 0x57, 0x48, 0x89, 0xcb, 0x48, 0x89, 0xd6, 0x49, 0x89, 0xc7,
    ];
    let call_off = pos.len();
    pos.extend_from_slice(&[0xff, 0x15, 0, 0, 0, 0]);
    patch_rel32(
        &mut pos,
        call_off + 2,
        PE_TEXT_VA + call_off as u64 + 6,
        PE_IAT_SLOT_VA,
    );
    pos.extend_from_slice(&[
        0x48, 0x01, 0xf3, 0x48, 0x01, 0xfb, 0x48, 0x01, 0xd8, 0x5f, 0x5e, 0x5b, 0xc3,
    ]);
    let pos_bytes = build_pe32_iat_bridge(&pos);
    let pos_path = dir.path().join("iat_pos.exe");
    fs::write(&pos_path, &pos_bytes).unwrap();

    let raw = ok(&[arg(&pos_path), "explain", "--json"]);
    let explain: Value = serde_json::from_str(&raw).unwrap();
    serde_json::from_str::<Report>(&raw)
        .unwrap()
        .verify_sources(&pos_bytes)
        .unwrap();
    assert!(explain["flow"].get("Ready").is_some(), "{explain}");
    let calls = abi_calls(&explain);
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0]["expr"]["AbiCall"]["provenance"],
        "external_abi_import"
    );
    assert_eq!(calls[0]["expr"]["AbiCall"]["import_name"], "GetTickCount");
    assert_eq!(calls[0]["source"]["va"], PE_TEXT_VA + call_off as u64);
    assert_eq!(calls[0]["source"]["len"], 6);
    let c_out = ok(&[arg(&pos_path), "pseudocode", "--c-like"]);
    assert!(
        c_out.contains("GetTickCount(") && c_out.contains("/* external_abi_import */"),
        "{c_out}"
    );

    // Contrary control: reading Win64 volatile r8d after IAT call must stay Partial.
    let mut neg = vec![0x41, 0xb8, 0x11, 0x00, 0x00, 0x00, 0xff, 0x15, 0, 0, 0, 0];
    patch_rel32(&mut neg, 8, PE_TEXT_VA + 12, PE_IAT_SLOT_VA);
    neg.extend_from_slice(&[0x44, 0x01, 0xc0, 0xc3]);
    let neg_path = dir.path().join("iat_neg.exe");
    fs::write(&neg_path, build_pe32_iat_bridge(&neg)).unwrap();
    let neg_explain: Value =
        serde_json::from_str(&ok(&[arg(&neg_path), "explain", "--json"])).unwrap();
    assert!(
        neg_explain["flow"].get("Partial").is_some(),
        "{neg_explain}"
    );
}

#[test]
fn cli_ipa_ra_verified_summary_vs_unverified_internal_and_positional_args() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = vec![0x85, 0xf6, 0x74, 0x00]; // test esi, esi; je -> unverified_arm
    c.extend_from_slice(&[0x41, 0xb9, 0x55, 0x00, 0x00, 0x00]); // mov r9d, 0x55
    let call_verified = c.len();
    c.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0x44, 0x01, 0xc8, 0xc3]); // call verified_leaf; add eax, r9d; ret
    let unverified_arm = c.len();
    c[3] = (unverified_arm - 4) as u8;
    c.extend_from_slice(&[0x41, 0xb8, 0xff, 0xff, 0xff, 0xff]); // mov r8d, -1
    let call_unverified = c.len();
    c.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0xc3]); // call unverified_callee; ret
    let verified_leaf = c.len();
    c.extend_from_slice(&[0x8b, 0x07, 0xc3]); // mov eax, [rdi]; ret
    let unverified_callee = c.len();
    c.extend_from_slice(&[0x0f, 0xa2, 0xc3]); // cpuid; ret
    patch_call(&mut c, call_verified, verified_leaf);
    patch_call(&mut c, call_unverified, unverified_callee);

    let path = write_fixture(dir.path(), "ipa_ra.elf", false, &c);
    let explain: Value = serde_json::from_str(&ok(&[arg(&path), "explain", "--json"])).unwrap();
    assert!(explain["flow"].get("Ready").is_some(), "{explain}");
    let calls = abi_calls(&explain);
    assert!(
        calls
            .iter()
            .any(|a| a["expr"]["AbiCall"]["provenance"] == "verified_summary")
    );
    assert!(
        calls
            .iter()
            .any(|a| a["expr"]["AbiCall"]["provenance"] == "unverified_internal_abi")
    );
    let c_out = ok(&[arg(&path), "pseudocode", "--c-like"]);
    assert!(
        c_out.contains("/* verified_summary */")
            && c_out.contains("/* unverified_internal_abi */")
            && (c_out.contains("85u") || c_out.contains("0x55"))
            && c_out.contains("(arg1, arg2, arg3, arg4, 4294967295u)"),
        "{c_out}"
    );

    // Negative control: reading volatile r9d after unverified internal callee stays Partial.
    let mut neg = vec![
        0x41, 0xb9, 0x55, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x44, 0x01, 0xc8, 0xc3,
    ];
    let tgt = neg.len();
    neg.extend_from_slice(&[0x0f, 0xa2, 0xc3]);
    patch_call(&mut neg, 6, tgt);
    let neg_path = write_fixture(dir.path(), "ipa_ra_neg.elf", false, &neg);
    let neg_explain: Value =
        serde_json::from_str(&ok(&[arg(&neg_path), "explain", "--json"])).unwrap();
    assert!(
        neg_explain["flow"].get("Partial").is_some(),
        "{neg_explain}"
    );
}

#[test]
fn cli_zero_call_bridge_positive_and_contrary_controls() {
    let dir = tempfile::tempdir().unwrap();
    let positives: &[(&str, &[u8], &[&str])] = &[
        (
            "pos_wide.elf",
            &[
                0x48, 0x8b, 0x7f, 0x10, 0x8b, 0x87, 0x00, 0x12, 0x00, 0x00, 0xc3,
            ],
            &["0x1200", "4608"],
        ),
        (
            "pos_redzone.elf",
            &[
                0x48, 0x89, 0x7c, 0x24, 0xf8, 0x48, 0x8b, 0x44, 0x24, 0xf8, 0xc3,
            ],
            &["return "],
        ),
        (
            "pos_jcc.elf",
            &[
                0x4c, 0x39, 0xc6, 0x49, 0x0f, 0x4e, 0xc8, 0x78, 0x08, 0x7f, 0x0a, 0x7e, 0x0c, 0x48,
                0x89, 0xf8, 0xc3, 0x48, 0x89, 0xc8, 0xc3, 0x48, 0x89, 0xf8, 0xc3, 0x48, 0x89, 0xf0,
                0xc3,
            ],
            &["< 0ll"],
        ),
    ];
    for (name, code, any_of) in positives {
        let p = write_fixture(dir.path(), name, false, code);
        let explain: Value = serde_json::from_str(&ok(&[arg(&p), "explain", "--json"])).unwrap();
        assert!(explain["flow"].get("Ready").is_some(), "{name}: {explain}");
        let c_out = ok(&[arg(&p), "pseudocode", "--c-like"]);
        assert!(
            any_of.iter().any(|tok| c_out.contains(tok)),
            "{name}:\n{c_out}"
        );
        if *name == "pos_jcc.elf" {
            assert!(c_out.contains("<="), "{c_out}");
        }
    }

    // Aliasing store preserves both loads without CSE.
    let alias = write_fixture(
        dir.path(),
        "pos_alias.elf",
        false,
        &[0x8b, 0x07, 0xc7, 0x06, 0x07, 0, 0, 0, 0x03, 0x07, 0xc3],
    );
    let alias_explain: Value =
        serde_json::from_str(&ok(&[arg(&alias), "explain", "--json"])).unwrap();
    assert!(
        alias_explain["flow"].get("Ready").is_some(),
        "{alias_explain}"
    );
    let alias_c = ok(&[arg(&alias), "pseudocode", "--c-like"]);
    assert!(alias_c.matches("read_le32(").count() >= 2, "{alias_c}");

    // Negative controls: all must remain Flow::Partial.
    let negatives: &[(&str, bool, &[u8])] = &[
        (
            "neg_win64_redzone.exe",
            true,
            &[
                0x48, 0x89, 0x4c, 0x24, 0xf8, 0x48, 0x8b, 0x44, 0x24, 0xf8, 0xc3,
            ],
        ),
        (
            "neg_escaped_stack.elf",
            false,
            &[
                0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8d, 0x74, 0x24, 0x08,
                0x48, 0x89, 0x16, 0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x10, 0xc3,
            ],
        ),
        (
            "neg_fs_tls_other.elf",
            false,
            &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0, 0xc3],
        ),
        ("neg_indirect_call.elf", false, &[0xff, 0xd0, 0xc3]),
        (
            "neg_null_trap.elf",
            false,
            &[0x48, 0x89, 0x04, 0x25, 0, 0, 0, 0, 0xc3],
        ),
    ];
    for (name, pe, code) in negatives {
        let p = write_fixture(dir.path(), name, *pe, code);
        let explain: Value = serde_json::from_str(&ok(&[arg(&p), "explain", "--json"])).unwrap();
        assert!(
            explain["flow"].get("Partial").is_some(),
            "{name}: {explain}"
        );
    }
}

#[test]
fn project_sqlite_persistence_replay_and_overlay_r418() {
    assert_eq!(ANALYSIS_VERSION, 21);
    let dir = tempfile::tempdir().unwrap();
    let (code, _, _) = elf_plt_branch_code();
    let fixture = dir.path().join("plt_bridge.elf");
    let db = dir.path().join("bridge.revium");
    fs::write(&fixture, build_elf64_plt_bridge(&code)).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    fs::remove_file(&fixture).unwrap();
    let (snap, root) = parse_snapshot_and_root(&db);
    assert_eq!(root, ELF_TEXT_VA);
    let root_hex = format!("{root:#x}");

    let explain: Value =
        serde_json::from_str(&ok(&[arg(&db), "inspect", "explain", "--json"])).unwrap();
    assert!(explain["flow"].get("Ready").is_some(), "{explain}");
    let calls = abi_calls(&explain);
    assert_eq!(calls.len(), 2);
    assert!(
        calls
            .iter()
            .all(|a| a["expr"]["AbiCall"]["provenance"] == "external_abi_import")
    );

    let before_c = ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]);
    assert!(
        before_c.contains("free(")
            && before_c.contains("realloc(")
            && before_c.contains("/* external_abi_import */"),
        "{before_c}"
    );
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root_hex,
        "rename",
        "free_or_realloc",
    ]);
    ok(&[
        arg(&db),
        "note",
        &snap,
        &root_hex,
        "Verified PLT bridge entry",
    ]);

    let after_c = ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]);
    assert!(
        after_c.contains("free_or_realloc(")
            && after_c.contains("free(")
            && after_c.contains("realloc(")
            && after_c.contains("/* external_abi_import */"),
        "{after_c}"
    );
    assert!(ok(&[arg(&db), "show"]).contains("Verified PLT bridge entry"));
    assert!(ok(&[arg(&db), "replay"]).contains("Replay matched"));
    assert!(ok(&[arg(&db), "verify"]).contains("Verified 1"));
}

#[cfg(feature = "extensions")]
#[test]
fn mcp_prepare_and_live_stdio_json_rpc_bridge() {
    use revium_view::{View, digest};
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    let (code, _, _) = elf_plt_branch_code();
    let fixture = dir.path().join("plt_bridge.elf");
    let db = dir.path().join("bridge.revium");
    let (def_before, def_after, c_view) = (
        dir.path().join("default_before.view"),
        dir.path().join("default_after.view"),
        dir.path().join("c_like.view"),
    );
    fs::write(&fixture, build_elf64_plt_bridge(&code)).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    let (snap, root) = parse_snapshot_and_root(&db);
    ok(&[arg(&db), "prepare", arg(&def_before)]);
    let before = View::decode(&fs::read(&def_before).unwrap()).unwrap();
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &format!("{root:#x}"),
        "rename",
        "bridge_dispatch",
    ]);
    ok(&[arg(&db), "prepare", arg(&def_after)]);
    let after = View::decode(&fs::read(&def_after).unwrap()).unwrap();
    fn strip(v: &View) -> Vec<(&str, &str)> {
        v.records
            .iter()
            .map(|r| (r.kind.as_str(), r.text.as_str()))
            .collect()
    }
    assert_eq!(strip(&before), strip(&after));
    assert!(
        !after
            .records
            .iter()
            .any(|r| r.text.contains("bridge_dispatch"))
    );

    ok(&[arg(&db), "prepare", arg(&c_view), "--c-like"]);
    let c_grant = digest(&fs::read(&c_view).unwrap());
    assert!(ok(&[arg(&c_view), "preview"]).contains(&format!("SHA-256 {c_grant}")));

    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&c_view), "mcp", "--grant", &c_grant])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |msg: Value, stdin: &mut std::process::ChildStdin| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).unwrap() > 0);
        serde_json::from_str(&line).unwrap()
    };

    let init = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bridge-r418","version":"1"}}}),
        &mut stdin,
    );
    assert_eq!(init["id"], 1);
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let desc = rpc(
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"describe_view","arguments":{}}}),
        &mut stdin,
    );
    assert_ne!(desc["result"]["isError"], true);
    let view_snap = desc["result"]["structuredContent"]["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();

    let list = rpc(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_entities","arguments":{"view":c_grant,"snapshot":view_snap,"kind":"pseudocode","limit":50}}}),
        &mut stdin,
    );
    assert_ne!(list["result"]["isError"], true);
    let recs = list["result"]["structuredContent"]["records"]
        .as_array()
        .unwrap();
    let hit = recs
        .iter()
        .find(|r| {
            r["text"]
                .as_str()
                .is_some_and(|t| t.contains("free(") && t.contains("external_abi_import"))
        })
        .unwrap_or_else(|| panic!("missing free external_abi_import row: {recs:?}"));
    assert!(recs.iter().any(|r| {
        r["text"]
            .as_str()
            .is_some_and(|t| t.contains("realloc(") && t.contains("external_abi_import"))
    }));
    assert!(recs.iter().any(|r| {
        r["text"]
            .as_str()
            .is_some_and(|t| t.contains("bridge_dispatch"))
    }));

    let fact_id = hit["id"].as_str().unwrap().to_owned();
    let ev = rpc(
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_evidence","arguments":{"view":c_grant,"snapshot":view_snap,"fact":fact_id}}}),
        &mut stdin,
    );
    assert_ne!(ev["result"]["isError"], true);
    assert_eq!(
        ev["result"]["structuredContent"]["records"][0]["id"],
        fact_id
    );

    drop(stdin);
    assert!(child.wait().unwrap().success());
}
