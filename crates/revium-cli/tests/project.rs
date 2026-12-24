#[path = "../../revium-analysis/tests/support/mod.rs"]
pub mod support;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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

fn rejected(args: &[&str]) {
    assert!(!run(args).status.success(), "unexpected success: {args:?}");
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn snapshot(out: &str) -> String {
    let digest = out
        .lines()
        .find_map(|line| line.trim().strip_prefix("Snapshot "))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("missing Snapshot line in: {out}"));
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(
        digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "not lower hex: {digest}"
    );
    digest.to_owned()
}

fn import(fixture: &Path, db: &Path) -> String {
    snapshot(&ok(&[arg(fixture), "import", arg(db)]))
}

fn show(db: &Path) -> String {
    ok(&[arg(db), "show"])
}

#[test]
fn fresh_imports_match_and_survive_fixture_removal() {
    let dir = tempfile::TempDir::new().unwrap();
    let fixture = dir.path().join("fixture.bin");
    fs::write(&fixture, support::specimen()).unwrap();
    let db1 = dir.path().join("one.db");
    let db2 = dir.path().join("two.db");
    let first = import(&fixture, &db1);
    assert_eq!(first, import(&fixture, &db2));
    fs::remove_file(&fixture).unwrap();
    assert!(show(&db1).contains(&first));
    let map = ok(&[arg(&db1), "inspect", "map", "0x400110"]);
    assert!(map.to_lowercase().contains("zero-fill"), "{map}");
    let symbols = ok(&[arg(&db1), "inspect", "symbols", "draw"]);
    assert!(symbols.contains("player::draw"), "{symbols}");
    assert!(symbols.contains("ui::draw"), "{symbols}");
    ok(&[arg(&db1), "verify"]);
}

#[test]
fn rejected_import_preserves_work_and_stale_note_fails() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut data = support::specimen();
    assert!(data.len() > 0x100);
    let fixture = dir.path().join("fixture.bin");
    let db = dir.path().join("test.db");
    fs::write(&fixture, &data).unwrap();
    let first = import(&fixture, &db);
    ok(&[arg(&db), "note", &first, "0x400100", "first-note"]);
    let shown = show(&db);
    assert!(
        shown.contains(&first) && shown.contains("first-note"),
        "{shown}"
    );
    let truncated = dir.path().join("truncated.bin");
    fs::write(&truncated, &data[..data.len() / 2]).unwrap();
    rejected(&[arg(&truncated), "import", arg(&db)]);
    let shown = show(&db);
    assert!(
        shown.contains(&first) && shown.contains("first-note"),
        "{shown}"
    );
    ok(&[arg(&db), "verify"]);
    data[0x100] = 90;
    fs::write(&fixture, &data).unwrap();
    let second = import(&fixture, &db);
    assert_ne!(first, second);
    let shown = show(&db);
    assert!(
        shown.contains(&second) && !shown.contains("first-note"),
        "{shown}"
    );
    rejected(&[arg(&db), "note", &first, "0x400100", "stale-note"]);
    let shown = show(&db);
    assert!(!shown.contains("stale-note"), "{shown}");
    ok(&[arg(&db), "verify"]);
}

const A0: &str = "50bbaddbbf506a4cfa5a2171a54e7b37a66821492250effbf57334949fb50adf";
const A1: &str = "7e303028684b90d7e9831c5db8dce7d5b0269a47c5ae6827085033d2a398bfc5";

#[test]
fn clean_replays_and_pinned_views_are_portable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("örnek input.elf");
    for n in 0..3 {
        let db = dir.path().join(format!("independent-{n}.rev"));
        fs::write(&path, support::specimen()).unwrap();
        assert_eq!(import(&path, &db), A0);
        ok(&[arg(&db), "note", A0, "0x400108", "déjà vu"]);
        fs::write(&path, support::stripped_specimen()).unwrap();
        assert_eq!(import(&path, &db), A1);
        assert!(show(&db).contains("pending"));
        let prior = ok(&[arg(&db), "show", "--snapshot", A0]);
        assert!(prior.contains("déjà vu"));
        assert_eq!(snapshot(&ok(&[arg(&db), "replay"])), A1);
        assert_eq!(snapshot(&ok(&[arg(&db), "replay", "--snapshot", A0])), A0);
        let lines = ok(&[arg(&db), "inspect", "listing", "0x2000"]);
        assert_eq!(lines.lines().filter(|l| l.starts_with("VA ")).count(), 3);
        let log = ok(&[arg(&db), "history"]);
        assert!(log.contains(A0) && log.contains(A1));
    }
}

#[test]
fn view_coverage_does_not_confuse_unavailable_empty_and_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("player.elf");
    fs::write(&path, support::specimen()).unwrap();
    let empty = ok(&[arg(&path), "symbols", "missing"]);
    assert!(empty.contains("0 matching"));
    let page = ok(&[arg(&path), "strings", "--limit", "1"]);
    assert!(page.contains("partial"));
    fs::write(&path, support::stripped_specimen()).unwrap();
    let unsupported = run(&[arg(&path), "symbols", "draw"]);
    assert!(!unsupported.status.success());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("unsupported"));
    assert!(unsupported.stdout.is_empty());
}

#[test]
fn over_budget_input_preserves_published_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture");
    let db = dir.path().join("project");
    fs::write(&path, support::specimen()).unwrap();
    assert_eq!(import(&path, &db), A0);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(513 * 1024 * 1024)
        .unwrap();
    let result = run(&[arg(&path), "import", arg(&db)]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("max size"));
    assert_eq!(snapshot(&show(&db)), A0);
    assert_eq!(ok(&[arg(&db), "history"]).lines().count(), 1);
}
#[test]
fn structure_and_display_history_survive_independent_reconstruction() {
    let dir = tempfile::tempdir().unwrap();
    for (sample, root, format) in [
        (support::preview::elf_specimen(), 0x3ff100u64, "ELF64"),
        (support::preview::pe_specimen(), 0x140001000, "PE32+"),
    ] {
        let file = dir.path().join(format);
        fs::write(&file, sample).unwrap();
        assert!(ok(&[arg(&file), "info"]).contains(format));
        let db = file.with_extension("revium");
        let copy = file.with_extension("copy");
        let json = file.with_extension("json");
        let id = import(&file, &db);
        assert_eq!(id, import(&file, &copy));
        let view = ok(&[arg(&file), "structure", "--json"]);
        let draw = format!("{:#x}", root + 16);
        let field = format!("{:#x}", root + 4104);
        let output = run(&[
            arg(&db),
            "--stats",
            "edit",
            &id,
            "0",
            &draw,
            "rename",
            "render_preview",
        ]);
        assert!(output.status.success() && output.stderr.is_empty());
        ok(&[
            arg(&db),
            "edit",
            &id,
            "1",
            &field,
            "annotate",
            "unit unconfirmed",
        ]);
        rejected(&[arg(&db), "edit", &id, "1", &field, "undo"]);
        ok(&[arg(&db), "edit", &id, "2", &field, "undo"]);
        ok(&[arg(&db), "export", arg(&json)]);
        rejected(&[arg(&db), "export", arg(&json)]);
        let result = ok(&[arg(&copy), "apply", &id, "0", arg(&json)]);
        assert!(result.contains("\"appended\":3"));
        assert_eq!(show(&db), show(&copy));
        let shown = show(&copy);
        assert!(shown.contains("render_preview") && !shown.contains("unit unconfirmed"));
        assert!(shown.contains(&format!("Selection {field}")));
        assert_eq!(view, ok(&[arg(&copy), "inspect", "structure", "--json"]));
        assert!(ok(&[arg(&copy), "replay"]).contains("Replay matched"));
        assert!(ok(&[arg(&copy), "verify"]).contains("Verified 1"));
    }
}
#[test]
fn explanations_agree_between_raw_worker_and_project_without_a_second_input() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("elf", support::preview::elf_specimen()),
        ("pe", support::preview::pe_specimen()),
        ("wide", support::preview::wide_specimen(1023)),
    ] {
        let input = dir.path().join(name);
        let db = input.with_extension("revium");
        fs::write(&input, &bytes).unwrap();
        import(&input, &db);
        let json = ok(&[arg(&input), "explain", "--json"]);
        assert_eq!(json, ok(&[arg(&db), "inspect", "explain", "--json"]));
        let report: revium_analysis::semantics::Report = serde_json::from_str(&json).unwrap();
        report.verify_sources(&bytes).unwrap();
        if name == "wide" {
            assert_eq!((report.covered(), report.graph.lines.len()), (1, 2047));
        } else {
            let text = ok(&[arg(&db), "inspect", "explain"]);
            assert!(
                text.contains("Modeled 4/7")
                    && text.contains("u32 40   unit unknown")
                    && text.contains("unknown effect")
            );
            let effects = ok(&[arg(&input), "explain", "--effects"]);
            assert!(effects.contains("rax = zero_extend64(read_le32("));
        }
    }
}
#[test]
fn base_flow_survives_project_replay_and_distinguishes_conflicting_joins() {
    for pe in [false, true] {
        for conflict in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let raw = dir.path().join("join.bin");
            let db = dir.path().join("join.revium");
            fs::write(&raw, support::preview::base_flow(pe, conflict)).unwrap();
            import(&raw, &db);
            let expected = ok(&[arg(&raw), "memory", "--json"]);
            fs::remove_file(raw).unwrap();
            for opts in [
                vec!["inspect", "memory", "--json"],
                vec!["inspect", "memory", "--local", "--json"],
            ] {
                let mut args = vec![arg(&db)];
                args.extend(opts);
                let view: serde_json::Value = serde_json::from_str(&ok(&args)).unwrap();
                if args.len() == 4 {
                    assert_eq!(
                        view,
                        serde_json::from_str::<serde_json::Value>(&expected).unwrap()
                    );
                }
                let root = view["root"].as_u64().unwrap();
                let row = &view["base_flow"][(root + 12).to_string()];
                assert_eq!(row["status"], "Modeled");
                if conflict {
                    assert_eq!(row["stop_site"], root + 12);
                    assert_eq!(row["stop"], "Conflicting incoming bases");
                    assert!(row["origin"].is_null());
                } else {
                    assert_eq!(row["origin"], if pe { "rcx" } else { "rdi" });
                    assert_eq!(row["copies"], serde_json::json!([root + 4, root + 9]));
                    assert!(row["stop"].is_null());
                }
            }
        }
    }
}

#[test]
fn indexed_update_survives_reopen_as_one_unverified_observation() {
    for pe in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("update.bin");
        let db = dir.path().join("update.revium");
        fs::write(&raw, support::preview::update(pe)).unwrap();
        import(&raw, &db);
        let expected = ok(&[arg(&raw), "memory", "--json"]);
        fs::remove_file(raw).unwrap();
        assert_eq!(expected, ok(&[arg(&db), "inspect", "memory", "--json"]));
        let view: serde_json::Value = serde_json::from_str(&expected).unwrap();
        let root = view["root"].as_u64().unwrap();
        let rows = view["accesses"].as_array().unwrap();
        assert!(view["partial"].is_string());
        assert_eq!(rows.len(), 2);
        assert_eq!(view["operands"].as_object().unwrap().len(), 2);
        for (i, site, action, bits, disp) in [
            (0, root, "ReadWrite", 64, 24),
            (1, root + 6, "Read", 32, -4),
        ] {
            let row = &rows[i];
            assert_eq!(row["site"], site);
            assert_eq!(row["kind"], "Decoded");
            assert_eq!(row["action"], action);
            assert_eq!(row["verified"], false);
            assert!(row["data"].is_null());
            let parts = &view["operands"][site.to_string()];
            assert_eq!(parts["bits"], bits);
            assert_eq!(parts["displacement"], disp);
            assert_eq!(parts["base"], if pe { "rcx" } else { "rdi" });
        }
        let update = &view["operands"][root.to_string()];
        assert_eq!(update["scale"], 8);
        assert_eq!(update["index"], if pe { "rdx" } else { "rsi" });
        let shown = ok(&[arg(&db), "inspect", "memory"]);
        assert_eq!(shown.matches("ReadWrite 64-bit").count(), 1);
        assert_eq!(shown.matches("observation").count(), 2);
    }
}

#[test]
fn copy_field_hints_name_both_sites_in_each_projection() {
    for pe in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("copy.bin");
        let base = if pe { 0x41 } else { 0x47 };
        let bytes = support::preview::arithmetic(pe, &[0x8b, base, 32, 0x89, base, 36, 0xc3]);
        fs::write(&raw, bytes).unwrap();
        let view: serde_json::Value =
            serde_json::from_str(&ok(&[arg(&raw), "memory", "--json"])).unwrap();
        let root = view["root"].as_u64().unwrap();
        for flag in ["--ssa", "--c-like"] {
            let shown = ok(&[arg(&raw), "pseudocode", flag]);
            assert!(shown.contains(&format!("0x20    word32 read at {root:#x}")));
            assert!(shown.contains(&format!("0x24    word32 write at {:#x}", root + 3)));
        }
    }
}

#[test]
fn memory_queries_match_saved_snapshots_and_ignore_analyst_labels() {
    for pe in [false, true] {
        for (bytes, kind, len) in [
            (support::preview::palette(pe), "Table", 2),
            (support::preview::lanes(pe), "Field", 3),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let raw = dir.path().join("fixture.bin");
            let db = dir.path().join("saved.revium");
            fs::write(&raw, &bytes).unwrap();
            let id = import(&raw, &db);
            let expected = ok(&[arg(&raw), "memory", "--local", "--json"]);
            fs::remove_file(&raw).unwrap();
            let read = || ok(&[arg(&db), "inspect", "memory", "--local", "--json"]);
            assert_eq!(expected, read());
            let doc: serde_json::Value = serde_json::from_str(&expected).unwrap();
            let rows = doc["accesses"].as_array().unwrap();
            assert_eq!(rows.len(), len);
            assert!(
                rows.iter()
                    .all(|r| r["kind"] == kind && r["verified"] == true)
            );
            let site = format!("{:#x}", rows[0]["site"].as_u64().unwrap());
            ok(&[
                arg(&db),
                "edit",
                &id,
                "0",
                &site,
                "annotate",
                "Analyst interpretation",
            ]);
            assert!(show(&db).contains("Analyst interpretation"));
            assert_eq!(expected, read());
            ok(&[arg(&db), "edit", &id, "1", &site, "undo"]);
            assert!(!show(&db).contains("Analyst interpretation"));
            assert_eq!(expected, read());
        }
    }
}

#[test]
fn call_evidence_survives_saved_projects_and_local_walks_skip_callees() {
    let dir = tempfile::tempdir().unwrap();
    for pe in [false, true] {
        let fixture = dir.path().join(format!("relay-{pe}"));
        let project = fixture.with_extension("revium");
        fs::write(&fixture, support::preview::relay(pe)).unwrap();
        import(&fixture, &project);
        let direct = ok(&[arg(&fixture), "calls", "--json"]);
        let saved = ok(&[arg(&project), "inspect", "calls", "--json"]);
        assert_eq!(direct, saved);
        let report: serde_json::Value = serde_json::from_str(&direct).unwrap();
        let sites = report["sites"].as_array().unwrap();
        assert_eq!(sites.len(), 2);
        assert!(sites.iter().all(|r| r["verified"] == true));
        assert!(sites[0]["result_writer"].is_number());
        assert_eq!(sites[1]["inputs"][0]["producer"], sites[0]["result_writer"]);
        assert_eq!(
            sites[1]["inputs"][1]["register"],
            if pe { "rdx" } else { "rsi" }
        );
        let local = ok(&[arg(&project), "inspect", "calls", "--local", "--json"]);
        let local: serde_json::Value = serde_json::from_str(&local).unwrap();
        assert_eq!(local["instructions"], 4);
        assert!(local["sites"][0]["result"].is_null());
        assert_eq!(local["sites"][1]["verified"], false);
        let explain = ok(&[arg(&fixture), "explain", "--local", "--json"]);
        let graph: serde_json::Value = serde_json::from_str(&explain).unwrap();
        assert_eq!(graph["graph"]["lines"].as_object().unwrap().len(), 4);
        assert_eq!(graph["graph"]["local_only"], true);
        let at = format!("{:#x}", sites[1]["target"].as_u64().unwrap());
        let leaf = ok(&[
            arg(&project),
            "inspect",
            "calls",
            "--local",
            "--start",
            &at,
            "--json",
        ]);
        let leaf: serde_json::Value = serde_json::from_str(&leaf).unwrap();
        assert_eq!(leaf["root"], sites[1]["target"]);
        assert_eq!(leaf["instructions"], 2);
        assert_eq!(leaf["sites"], serde_json::json!([]));
    }
}

#[test]
fn projected_arithmetic_keeps_evidence_across_project_replay() {
    for pe in [false, true] {
        for (fixture, token) in [
            (support::preview::blend(pe), "rotate_left32("),
            (support::preview::weights(pe), "read_byte("),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let file = tmp.path().join("control");
            let project = tmp.path().join("example.revium");
            fs::write(&file, fixture).unwrap();
            let text = ok(&[arg(&file), "pseudocode", "--c-like"]);
            assert!(text.contains(token), "{text}");
            import(&file, &project);
            fs::remove_file(&file).unwrap();
            assert_eq!(
                ok(&[arg(&project), "inspect", "pseudocode", "--c-like"]),
                text
            );
        }
    }
}

#[test]
fn c_like_reopens_without_the_original_and_keeps_explicit_view_choices() {
    for pe in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("test");
        let db = temp.path().join("test.revium");
        fs::write(&file, support::preview::leaf(pe)).unwrap();
        let output = ok(&[arg(&file), "pseudocode", "--c-like"]);
        assert!(output.contains("uint32_t sub_") && output.contains("return (value3 + 9u);"));
        rejected(&[arg(&file), "pseudocode", "--c-like", "--ssa"]);
        rejected(&[
            arg(&file),
            "pseudocode",
            "--c-like",
            "--dependencies",
            "0x2000",
        ]);
        import(&file, &db);
        fs::remove_file(&file).unwrap();
        assert_eq!(output, ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]));
        // `cpuid; ret` (0x0f 0xa2 0xc3): unmodeled effect (unlike `ud2`, modeled as trap in R4.18.5).
        fs::write(&file, support::preview::arithmetic(pe, &[0x0f, 0xa2, 0xc3])).unwrap();
        let partial = ok(&[arg(&file), "pseudocode", "--c-like"]);
        assert!(partial.contains("Partial analysis") && !partial.contains("uint32_t sub_"));
    }
}
#[test]
fn joined_pseudocode_round_trips_on_both_formats_and_defers_unsafe_assumptions() {
    let dir = tempfile::tempdir().unwrap();
    for pe in [false, true] {
        let file = dir.path().join(if pe { "math.exe" } else { "math.elf" });
        let project = file.with_extension(if pe { "pe.revium" } else { "elf.revium" });
        let bytes = support::preview::diamond(pe);
        fs::write(&file, &bytes).unwrap();
        import(&file, &project);
        let flat = ok(&[arg(&file), "pseudocode", "--ssa"]);
        assert!(flat.contains("phi("));
        let structured = ok(&[arg(&file), "pseudocode"]);
        assert!(
            structured.contains("if v1 {")
                && structured.contains("} else {")
                && structured.contains("8 / 8 modeled")
        );
        assert_eq!(structured, ok(&[arg(&project), "inspect", "pseudocode"]));
        let json = ok(&[arg(&project), "inspect", "explain", "--json"]);
        let decoded: revium_analysis::semantics::Report = serde_json::from_str(&json).unwrap();
        decoded.verify_sources(&bytes).unwrap();
        assert!(matches!(
            decoded.flow,
            revium_analysis::semantics::Flow::Ready(_)
        ));
    }
    let incomplete = dir.path().join("incomplete.elf");
    fs::write(&incomplete, support::preview::elf_specimen()).unwrap();
    let partial = ok(&[arg(&incomplete), "pseudocode"]);
    assert!(partial.contains("Partial analysis") && !partial.contains("return"));
}

#[test]
fn imported_and_human_types_survive_reanalysis_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("preview.elf");
    let db = dir.path().join("preview.revium");
    let imported = dir.path().join("imported.revium");
    let json = dir.path().join("proposal.json");
    fs::write(&file, support::preview::elf_specimen()).unwrap();
    let id = import(&file, &db);
    import(&file, &imported);
    let original = ok(&[arg(&db), "inspect", "explain", "--json"]);
    ok(&[
        arg(&imported),
        "edit",
        &id,
        "0",
        "0x400108",
        "propose",
        "synthetic",
        "i32",
    ]);
    ok(&[arg(&imported), "export", arg(&json)]);
    ok(&[arg(&db), "apply", &id, "0", arg(&json)]);
    ok(&[arg(&db), "edit", &id, "1", "0x400108", "choose", "u32"]);
    assert_eq!(original, ok(&[arg(&db), "inspect", "explain", "--json"]));
    let before = show(&db);
    assert!(
        before.contains("Human choice")
            && before.contains("synthetic")
            && before.contains("Type conflict")
    );
    ok(&[arg(&db), "edit", &id, "2", "0x400108", "undo"]);
    let after = show(&db);
    assert!(
        after.contains("synthetic")
            && !after.contains("Human choice")
            && !after.contains("Type conflict")
    );
    assert!(ok(&[arg(&db), "verify"]).contains("Verified"));
}

#[test]
fn discovery_loops_and_stack_reads_survive_reopen() {
    use support::preview::{countdown, local_word, saved_word, sum_loop};
    for pe in [false, true] {
        for (bytes, expected) in [
            (support::preview::leaf(pe), "call 0x"),
            (support::preview::cases(pe), "switch "),
            (support::preview::grid(pe), "Loop with explicit edges"),
            (support::preview::latches(pe), "Loop with explicit edges"),
            (support::preview::fields(pe), "ptr64?"),
            (support::preview::invariant(pe), "read_u32"),
            (sum_loop(pe), "loop {"),
            (local_word(pe), "sign_extend_i8"),
            (countdown(pe), "Pre-test loop"),
            (saved_word(pe), "read_u32"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let raw = dir.path().join("control");
            let db = dir.path().join("saved.revium");
            fs::write(&raw, &bytes).unwrap();
            import(&raw, &db);
            for command in ["functions", "explain"] {
                let json = ok(&[arg(&raw), command, "--json"]);
                assert_eq!(json, ok(&[arg(&db), "inspect", command, "--json"]));
                if command == "explain" {
                    let r: revium_analysis::semantics::Report =
                        serde_json::from_str(&json).unwrap();
                    r.verify_sources(&bytes).unwrap();
                }
            }
            assert_eq!(
                ok(&[arg(&raw), "pseudocode", "--ssa"]),
                ok(&[arg(&db), "inspect", "pseudocode", "--ssa"])
            );
            if expected == "call 0x" {
                let r = revium_analysis::Image::parse(&bytes)
                    .unwrap()
                    .explain(None)
                    .unwrap();
                let va = format!("{:#x}", r.graph.root + 11);
                let slice = ok(&[arg(&raw), "pseudocode", "--dependencies", &va]);
                assert_eq!(
                    slice,
                    ok(&[arg(&db), "inspect", "pseudocode", "--dependencies", &va])
                );
                assert!(slice.contains("Data dependencies") && slice.contains("imul"));
            }
            let text = ok(&[arg(&raw), "pseudocode"]);
            fs::remove_file(&raw).unwrap();
            assert_eq!(text, ok(&[arg(&db), "inspect", "pseudocode"]));
            assert!(text.contains(expected), "{text}");
            if matches!(expected, "Pre-test loop" | "read_u32") {
                let abi = if pe { "Windows x64" } else { "System V AMD64" };
                assert!(
                    text.contains(abi) && text.contains(if pe { "#2  rdx" } else { "#2  rsi" }),
                    "{text}"
                );
            }
        }
    }
}
