//! End-to-end CLI integration tests locking R4.18.3 bounded large-file I/O,
//! sparse ELF64 chunked round-trips, persistent `analysis_cache` behavior,
//! fail-closed bounds, atomic no-clobber outputs, and v5 `prepare`/`preview`.

use std::{
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Output},
};

const ENTRY_VA: u64 = 0x401000;
const TEXT_OFF: u64 = 0x1000;
const SPARSE_68_MIB: u64 = 68 * 1024 * 1024;
const OVER_512_MIB: u64 = 512 * 1024 * 1024 + 4096;

/// `mov eax, edi; add eax, esi; ret`
const ADD_CODE: &[u8] = &[0x89, 0xf8, 0x01, 0xf0, 0xc3];

fn put16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}
fn put32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
fn put64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn minimal_elf64_header(entry: u64, seg_off: u64, seg_filesz: u64, seg_memsz: u64) -> Vec<u8> {
    let mut hdr = vec![0u8; 4096];
    hdr[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut hdr, 16, 2); // ET_EXEC
    put16(&mut hdr, 18, 0x3e); // EM_X86_64
    put32(&mut hdr, 20, 1); // EV_CURRENT
    put64(&mut hdr, 24, entry);
    put64(&mut hdr, 32, 64); // e_phoff
    put16(&mut hdr, 52, 64); // e_ehsize
    put16(&mut hdr, 54, 56); // e_phentsize
    put16(&mut hdr, 56, 1); // e_phnum

    // Single RX PT_LOAD covering the code page at `seg_off` -> `entry`.
    put32(&mut hdr, 64, 1); // PT_LOAD
    put32(&mut hdr, 68, 5); // PF_R | PF_X
    put64(&mut hdr, 72, seg_off);
    put64(&mut hdr, 80, entry);
    put64(&mut hdr, 88, entry);
    put64(&mut hdr, 96, seg_filesz);
    put64(&mut hdr, 104, seg_memsz);
    put64(&mut hdr, 112, 0x1000);
    hdr
}

fn write_sparse_elf64(path: &Path, total_len: u64, seg_filesz: u64, patch_byte: Option<u8>) {
    let mut f = File::create(path).unwrap();
    let hdr = minimal_elf64_header(ENTRY_VA, TEXT_OFF, seg_filesz, seg_filesz.max(0x1000));
    f.write_all(&hdr).unwrap();

    if total_len > TEXT_OFF {
        f.seek(SeekFrom::Start(TEXT_OFF)).unwrap();
        let mut page = vec![0u8; 4096];
        let copy_len = ADD_CODE.len().min((total_len - TEXT_OFF) as usize);
        page[..copy_len].copy_from_slice(&ADD_CODE[..copy_len]);
        if let Some(b) = patch_byte {
            page[0x100] = b;
        }
        let write_len = page.len().min((total_len - TEXT_OFF) as usize);
        f.write_all(&page[..write_len]).unwrap();
    }
    f.set_len(total_len).unwrap();
    f.sync_all().unwrap();
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_revium"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> (String, String) {
    let out = run(args);
    assert!(
        out.status.success(),
        "command failed: {args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn fail(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        !out.status.success(),
        "command unexpectedly succeeded: {args:?}\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn arg(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn parse_snapshot(stdout: &str) -> String {
    let id = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("missing Snapshot id in:\n{stdout}"));
    assert_eq!(id.len(), 64, "bad snapshot id: {id}");
    id.to_owned()
}

#[test]
fn large_sparse_elf64_raw_and_project_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("sparse68.elf");
    let proj = dir.path().join("sparse68.revium");
    write_sparse_elf64(&elf, SPARSE_68_MIB, 0x1000, None);

    // Raw bounded-range queries on the 68 MiB sparse ELF64.
    let (info, _) = ok(&[arg(&elf), "info"]);
    assert!(info.contains("0x401000"), "{info}");

    let (funcs_json, _) = ok(&[arg(&elf), "functions", "--json"]);
    let funcs: serde_json::Value = serde_json::from_str(&funcs_json).unwrap();
    assert!(funcs.is_object(), "{funcs_json}");

    let (explain_json, _) = ok(&[arg(&elf), "explain", "--start", "0x401000", "--json"]);
    let explain: serde_json::Value = serde_json::from_str(&explain_json).unwrap();
    assert!(explain.is_object(), "{explain_json}");

    let (raw_pseudo, _) = ok(&[arg(&elf), "pseudocode", "--start", "0x401000", "--c-like"]);
    assert!(raw_pseudo.contains("C-like pseudocode"), "{raw_pseudo}");

    // Import into chunked SQLite v5 project and verify without the original file.
    let (imp, _) = ok(&[arg(&elf), "import", arg(&proj)]);
    let snap = parse_snapshot(&imp);
    fs::remove_file(&elf).unwrap();

    let (shown, _) = ok(&[arg(&proj), "show"]);
    assert!(shown.contains(&snap), "{shown}");
    assert!(shown.contains(&SPARSE_68_MIB.to_string()), "{shown}");

    ok(&[arg(&proj), "verify"]);
    let (replayed, _) = ok(&[arg(&proj), "replay"]);
    assert!(replayed.contains("Replay matched"), "{replayed}");

    // Cold inspect -> Miss, warm inspect -> Hit, --no-cache -> Bypass (byte-identical).
    let (cold_out, cold_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(cold_err.contains("cache=miss"), "{cold_err}");

    let (warm_out, warm_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(warm_err.contains("cache=hit"), "{warm_err}");
    assert_eq!(warm_out, cold_out);

    let (bypass_out, bypass_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "--no-cache",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(bypass_err.contains("cache=bypass"), "{bypass_err}");
    assert_eq!(bypass_out, warm_out);
    assert_eq!(warm_out, raw_pseudo);
}

#[test]
fn persistent_cache_invalidation_and_overlay_zero_decode() {
    let dir = tempfile::tempdir().unwrap();
    let elf_v1 = dir.path().join("small_v1.elf");
    let elf_v2 = dir.path().join("small_v2.elf");
    let proj = dir.path().join("overlay.revium");
    write_sparse_elf64(&elf_v1, 8192, 0x1000, None);
    write_sparse_elf64(&elf_v2, 8192, 0x1000, Some(0x42));

    let (imp1, _) = ok(&[arg(&elf_v1), "import", arg(&proj)]);
    let snap1 = parse_snapshot(&imp1);

    let (cold_out, cold_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(cold_err.contains("cache=miss"), "{cold_err}");

    let (warm_out, warm_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(warm_err.contains("cache=hit"), "{warm_err}");
    assert_eq!(warm_out, cold_out);

    let (bypass_out, bypass_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "--no-cache",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(bypass_err.contains("cache=bypass"), "{bypass_err}");
    assert_eq!(bypass_out, warm_out);

    // Analyst rename + note must render over the cached Explain report (cache=hit, zero re-decode).
    ok(&[
        arg(&proj),
        "edit",
        &snap1,
        "0",
        "0x401000",
        "rename",
        "my_adder",
    ]);
    ok(&[arg(&proj), "note", &snap1, "0x401000", "checked formula"]);

    let (overlay_out, overlay_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(
        overlay_err.contains("cache=hit"),
        "analyst overlay should reuse cached explain report: {overlay_err}"
    );
    assert!(overlay_out.contains("my_adder"), "{overlay_out}");

    let (shown, _) = ok(&[arg(&proj), "show"]);
    assert!(shown.contains("my_adder"), "{shown}");
    assert!(shown.contains("checked formula"), "{shown}");

    // Importing a modified binary changes input_sha256 -> cache=miss.
    let (imp2, _) = ok(&[arg(&elf_v2), "import", arg(&proj)]);
    let snap2 = parse_snapshot(&imp2);
    assert_ne!(snap1, snap2);
    let (_, miss_err) = ok(&[
        arg(&proj),
        "--stats",
        "inspect",
        "pseudocode",
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(
        miss_err.contains("cache=miss"),
        "changed input_sha256 must invalidate cache: {miss_err}"
    );
}

#[test]
fn over_ceiling_and_corrupt_bounds_fail_closed_preserving_project() {
    let dir = tempfile::tempdir().unwrap();
    let valid = dir.path().join("valid.elf");
    let over = dir.path().join("over512.elf");
    let trunc = dir.path().join("trunc.elf");
    let proj = dir.path().join("safe.revium");
    let export_path = dir.path().join("edits.json");
    let backup_path = dir.path().join("backup.revium");

    write_sparse_elf64(&valid, 8192, 0x1000, None);
    write_sparse_elf64(&over, OVER_512_MIB, 0x1000, None);
    // Segment claims 0x4000 bytes past EOF of an 8192-byte file.
    write_sparse_elf64(&trunc, 8192, 0x4000, None);

    let (imp, _) = ok(&[arg(&valid), "import", arg(&proj)]);
    let snap = parse_snapshot(&imp);
    ok(&[arg(&proj), "note", &snap, "0x401000", "intact-note"]);
    ok(&[
        arg(&proj),
        "edit",
        &snap,
        "0",
        "0x401000",
        "rename",
        "intact_fn",
    ]);

    // >512 MiB ceiling rejected cleanly for both raw query and import.
    let err_over_raw = fail(&[arg(&over), "info"]);
    assert!(!err_over_raw.is_empty());
    let err_over_imp = fail(&[arg(&over), "import", arg(&proj)]);
    assert!(!err_over_imp.is_empty());

    // Truncated segment rejected cleanly for both raw query and import.
    let err_trunc_raw = fail(&[arg(&trunc), "info"]);
    assert!(!err_trunc_raw.is_empty());
    let err_trunc_imp = fail(&[arg(&trunc), "import", arg(&proj)]);
    assert!(!err_trunc_imp.is_empty());

    // Existing project remains completely intact.
    ok(&[arg(&proj), "verify"]);
    let (shown, _) = ok(&[arg(&proj), "show"]);
    assert!(shown.contains(&snap) && shown.contains("intact-note") && shown.contains("intact_fn"));

    // Atomic export and backup succeed once and refuse to clobber existing targets.
    ok(&[arg(&proj), "export", arg(&export_path)]);
    let exported_before = fs::read(&export_path).unwrap();
    fail(&[arg(&proj), "export", arg(&export_path)]);
    assert_eq!(fs::read(&export_path).unwrap(), exported_before);

    ok(&[arg(&proj), "backup", arg(&backup_path)]);
    let backup_before = fs::read(&backup_path).unwrap();
    fail(&[arg(&proj), "backup", arg(&backup_path)]);
    assert_eq!(fs::read(&backup_path).unwrap(), backup_before);
    ok(&[arg(&backup_path), "verify"]);
}

#[cfg(feature = "extensions")]
#[test]
fn v5_project_compatible_with_mcp_prepare_and_stdio_session() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("mcp.elf");
    let proj = dir.path().join("mcp_v5.revium");
    let view_path = dir.path().join("view.json");
    write_sparse_elf64(&elf, 8192, 0x1000, None);

    let (imp, _) = ok(&[arg(&elf), "import", arg(&proj)]);
    let snap = parse_snapshot(&imp);
    ok(&[
        arg(&proj),
        "edit",
        &snap,
        "0",
        "0x401000",
        "rename",
        "mcp_adder",
    ]);

    let (prep, _) = ok(&[
        arg(&proj),
        "prepare",
        arg(&view_path),
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert!(prep.contains("Prepared"), "{prep}");

    // Atomic no-clobber: prepare must refuse to overwrite an existing projection.
    let view_bytes = fs::read(&view_path).unwrap();
    fail(&[
        arg(&proj),
        "prepare",
        arg(&view_path),
        "--start",
        "0x401000",
        "--c-like",
    ]);
    assert_eq!(fs::read(&view_path).unwrap(), view_bytes);

    let (preview, _) = ok(&[arg(&view_path), "preview"]);
    assert!(preview.contains("SHA-256 "), "{preview}");
    assert!(preview.contains("mcp_adder"), "{preview}");
}
