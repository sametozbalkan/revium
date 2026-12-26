#[path = "../../revium-analysis/tests/support/mod.rs"]
mod support;

use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_revium")
}

fn run_ok(cwd: &Path, args: &[&str]) -> (String, String) {
    let out = Command::new(bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawning revium");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "command failed {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        args
    );
    (stdout, stderr)
}

#[test]
fn sandbox_check_json_passes_all_live_probes() {
    let temp = tempfile::tempdir().unwrap();
    let (stdout, _stderr) = run_ok(temp.path(), &["sandbox-check", "--json"]);
    let doc: Value = serde_json::from_str(&stdout).expect("valid sandbox-check JSON");
    assert_eq!(doc["schema"], "revium.sandbox_check/1");
    assert_eq!(doc["status"], "enforced", "full report: {doc}");
    assert_eq!(doc["all_passed"], true, "full report: {doc}");

    let mechs = doc["mechanisms"].as_array().expect("mechanisms array");
    assert!(!mechs.is_empty(), "mechanisms must be non-empty");
    if cfg!(target_os = "windows") {
        for m in [
            "windows_appcontainer",
            "windows_job_object",
            "windows_handle_list",
            "env_clear",
            "neutral_cwd",
        ] {
            assert!(
                mechs.iter().any(|v| v == m),
                "missing expected mechanism {m} in {mechs:?}"
            );
        }
    } else if cfg!(target_os = "linux") {
        assert!(
            mechs.iter().any(|v| v
                .as_str()
                .is_some_and(|s| s.starts_with("linux_landlock_v"))),
            "missing landlock mechanism in {mechs:?}"
        );
        for m in [
            "linux_seccomp_bpf",
            "linux_rlimit",
            "linux_no_new_privs",
            "env_clear",
            "neutral_cwd",
        ] {
            assert!(
                mechs.iter().any(|v| v == m),
                "missing expected mechanism {m} in {mechs:?}"
            );
        }
    }

    let untested = doc["untested_hosts"]
        .as_array()
        .expect("untested_hosts array");
    assert!(untested.iter().any(|v| v == "macos-arm64"));

    let checks = doc["checks"].as_object().expect("checks object");
    for key in [
        "fs_read_denied",
        "fs_write_denied",
        "net_tcp_denied",
        "net_udp_denied",
        "spawn_denied",
        "env_cleared",
        "cwd_isolated",
        "memory_limit_enforced",
        "timeout_cleanup_enforced",
    ] {
        let entry = checks
            .get(key)
            .unwrap_or_else(|| panic!("missing check {key}"));
        assert_eq!(entry["passed"], true, "check {key} failed: {entry}");
    }
}

#[test]
fn stats_reports_enforced_and_dev_escape_hatch_warns() {
    let temp = tempfile::tempdir().unwrap();
    let elf = temp.path().join("demo.elf");
    fs::write(&elf, support::preview::elf_specimen()).unwrap();

    let (_out, stderr_enforced) = run_ok(temp.path(), &["--stats", "demo.elf", "info"]);
    assert!(
        stderr_enforced.contains("sandbox=enforced"),
        "expected sandbox=enforced in stderr: {stderr_enforced}"
    );
    assert!(
        !stderr_enforced.contains("sandbox=unsandboxed_dev"),
        "unexpected unsandboxed_dev in enforced stderr: {stderr_enforced}"
    );

    let (_out, stderr_dev) = run_ok(
        temp.path(),
        &["--allow-unsandboxed-dev", "--stats", "demo.elf", "info"],
    );
    assert!(
        stderr_dev.contains("UNSANDBOXED"),
        "expected UNSANDBOXED warning in stderr: {stderr_dev}"
    );
    assert!(
        stderr_dev.contains("sandbox=unsandboxed_dev"),
        "expected sandbox=unsandboxed_dev in stderr: {stderr_dev}"
    );
    assert!(
        !stderr_dev.contains("sandbox=enforced"),
        "unexpected sandbox=enforced in dev stderr: {stderr_dev}"
    );
}

#[test]
fn worker_modes_plain_batch_project_and_ranged_run_sandboxed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let elf_bytes = support::preview::elf_specimen();
    fs::write(root.join("demo.elf"), &elf_bytes).unwrap();

    // Plain + project import/inspect
    let (_, s_imp) = run_ok(root, &["--stats", "demo.elf", "import", "p.revium"]);
    assert!(s_imp.contains("sandbox=enforced"), "{s_imp}");
    let (_, s_ins) = run_ok(root, &["--stats", "p.revium", "inspect", "info"]);
    assert!(s_ins.contains("sandbox=enforced"), "{s_ins}");

    // Batch mode
    let (batch_out, s_batch) = run_ok(root, &["--stats", "demo.elf", "decompile-all", "--json"]);
    assert!(s_batch.contains("sandbox=enforced"), "{s_batch}");
    let doc: Value = serde_json::from_str(&batch_out).expect("batch JSON");
    assert_eq!(doc["schema"], "revium.decompile_all/1");

    // Ranged (>64 MiB) sparse file
    let large_path = root.join("large.elf");
    let large_len: u64 = 65 * 1024 * 1024;
    let f = fs::File::create(&large_path).unwrap();
    f.set_len(large_len).unwrap();
    drop(f);
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut wf = fs::OpenOptions::new()
            .write(true)
            .open(&large_path)
            .unwrap();
        wf.seek(SeekFrom::Start(0)).unwrap();
        wf.write_all(&elf_bytes).unwrap();
    }
    let (_, s_ranged) = run_ok(root, &["--stats", "large.elf", "info"]);
    assert!(s_ranged.contains("mode=ranged"), "{s_ranged}");
    assert!(s_ranged.contains("sandbox=enforced"), "{s_ranged}");
}

#[cfg(feature = "extensions")]
#[test]
fn prepare_types_calls_and_provider_run_sandboxed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("demo.elf"), support::preview::elf_specimen()).unwrap();
    run_ok(root, &["demo.elf", "import", "p.revium"]);

    let sdk_origins = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/origins.json");
    let (_, s_types) = run_ok(
        root,
        &["--stats", "p.revium", "prepare", "v_types", "--types"],
    );
    assert!(s_types.contains("sandbox=enforced"), "{s_types}");

    let (_, s_calls) = run_ok(
        root,
        &["--stats", "p.revium", "prepare", "v_calls", "--calls"],
    );
    assert!(s_calls.contains("sandbox=enforced"), "{s_calls}");

    let (_, s_prov) = run_ok(
        root,
        &[
            "--stats",
            "p.revium",
            "prepare",
            "v_prov",
            "--provider",
            sdk_origins.to_str().unwrap(),
        ],
    );
    assert!(s_prov.contains("sandbox=enforced"), "{s_prov}");
}
