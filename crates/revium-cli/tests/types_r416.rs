#[path = "../../revium-analysis/tests/support/mod.rs"]
pub mod support;

use revium_analysis::semantics::TypeReport;
use serde_json::Value;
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

fn rejected(args: &[&str]) -> String {
    let out = run(args);
    assert!(!out.status.success(), "unexpected success: {args:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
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

fn fixed_struct_copy(pe: bool) -> Vec<u8> {
    let mov = [0x49, 0x89, if pe { 0xc8 } else { 0xf8 }];
    let mut code = mov.to_vec();
    code.extend_from_slice(&[
        0x41, 0x8b, 0x00, // mov eax, [r8]
        0x41, 0x0f, 0xb7, 0x50, 0x04, // movzx edx, word [r8+4]
        0x41, 0x0f, 0xbe, 0x48, 0x06, // movsx ecx, byte [r8+6]
        0x4d, 0x8b, 0x48, 0x08, // mov r9, [r8+8]
        0x01, 0xd0, 0x01, 0xc8, 0xc3,
    ]);
    support::preview::arithmetic(pe, &code)
}

fn ambiguous_struct_or_array(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    let code = [0x8b, base, 0x8b, 0x50 | base, 0x04, 0x01, 0xd0, 0xc3];
    support::preview::arithmetic(pe, &code)
}

fn overlap_conflict(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    let code = [0x8b, base, 0x0f, 0xb7, 0x50 | base, 0x02, 0x01, 0xd0, 0xc3];
    support::preview::arithmetic(pe, &code)
}

fn signed_unsigned_conflict(pe: bool) -> Vec<u8> {
    let base = if pe { 1 } else { 7 };
    let code = [
        0x0f,
        0xbf,
        0x40 | base,
        0x04,
        0x0f,
        0xb7,
        0x50 | base,
        0x04,
        0x01,
        0xd0,
        0xc3,
    ];
    support::preview::arithmetic(pe, &code)
}

fn changed_base_conflict(pe: bool) -> Vec<u8> {
    let (first, second) = if pe { (0xc8, 0xd0) } else { (0xf8, 0xf0) };
    let code = [
        0x85, 0xc0, 0x74, 0x05, 0x49, 0x89, first, 0xeb, 0x03, 0x49, 0x89, second, 0x41, 0x8b,
        0x40, 0x18, 0xc3,
    ];
    support::preview::arithmetic(pe, &code)
}

fn skipped_param_abi(pe: bool) -> Vec<u8> {
    if pe {
        // Reads only rdx (#2) and r8 (#3), skipping rcx (#1).
        support::preview::arithmetic(true, &[0x89, 0xd0, 0x44, 0x01, 0xc0, 0xc3])
    } else {
        // Reads only rsi (#2) and rdx (#3), skipping rdi (#1).
        support::preview::arithmetic(false, &[0x89, 0xf0, 0x01, 0xd0, 0xc3])
    }
}

fn query_types_json(bin: &Path) -> TypeReport {
    let raw = ok(&[arg(bin), "types", "--json"]);
    serde_json::from_str(&raw).unwrap()
}

fn inspect_types_json(db: &Path) -> (TypeReport, Value) {
    let raw = ok(&[arg(db), "inspect", "types", "--json"]);
    (
        serde_json::from_str(&raw).unwrap(),
        serde_json::from_str(&raw).unwrap(),
    )
}

#[test]
fn cli_types_recovers_struct_copy_ambiguity_conflicts_and_abis() {
    let dir = tempfile::tempdir().unwrap();
    for (pe, abi, reg) in [(false, "sysv_amd64", "rdi"), (true, "win64", "rcx")] {
        let tag = if pe { "pe" } else { "elf" };

        // 1. Mixed-width struct recovered across a base-register copy.
        let fixed = dir.path().join(format!("fixed_{tag}.bin"));
        fs::write(&fixed, fixed_struct_copy(pe)).unwrap();
        let report = query_types_json(&fixed);
        let text = ok(&[arg(&fixed), "types"]);
        assert_eq!(report.abi, abi);
        assert_eq!(report.signature.abi, abi);
        assert_eq!(report.layouts.len(), 1);
        let lay = &report.layouts[0];
        assert_eq!(lay.base_register, reg);
        assert_eq!(lay.abi_param_slot, Some(1));
        assert!(!lay.copy_sites.is_empty());
        assert_eq!(lay.fields.len(), 4);
        assert_eq!(lay.fields[1].proposed_type, "u16");
        assert_eq!(lay.fields[2].proposed_type, "i8");
        assert!(lay.conflicts.is_empty());
        assert!(
            text.contains(&format!("ABI {abi}"))
                && text.contains(&format!("Layout base {reg} (param #1)"))
                && text.contains("Copy sites"),
            "{text}"
        );

        // 2. Ambiguous struct vs array without inventing bounds.
        let ambig = dir.path().join(format!("ambig_{tag}.bin"));
        fs::write(&ambig, ambiguous_struct_or_array(pe)).unwrap();
        let report = query_types_json(&ambig);
        let text = ok(&[arg(&ambig), "types"]);
        let lay = &report.layouts[0];
        let kinds: Vec<&str> = lay.kind_proposals.iter().map(|k| k.kind.as_str()).collect();
        assert_eq!(kinds, vec!["struct", "array"]);
        assert!(lay.kind_proposals.iter().all(|k| k.ambiguous));
        assert!(lay.kind_proposals.iter().all(|k| k.element_count.is_none()));
        assert!(lay.conflicts.iter().any(|c| c.kind == "struct_or_array"));
        assert!(
            text.contains("struct(ambiguous)")
                && text.contains("array(")
                && text.contains("count=unknown")
                && text.contains("Conflict [struct_or_array]"),
            "{text}"
        );

        // 3. Overlapping field conflict.
        let overlap = dir.path().join(format!("overlap_{tag}.bin"));
        fs::write(&overlap, overlap_conflict(pe)).unwrap();
        let report = query_types_json(&overlap);
        let text = ok(&[arg(&overlap), "types"]);
        assert!(
            report.layouts[0]
                .conflicts
                .iter()
                .any(|c| c.kind == "overlapping_field")
        );
        assert!(text.contains("Conflict [overlapping_field]"), "{text}");

        // 4. Signed / unsigned conflict on the exact same field.
        let signed = dir.path().join(format!("signed_{tag}.bin"));
        fs::write(&signed, signed_unsigned_conflict(pe)).unwrap();
        let report = query_types_json(&signed);
        let text = ok(&[arg(&signed), "types"]);
        assert_eq!(report.layouts[0].fields.len(), 1);
        assert_eq!(report.layouts[0].fields[0].signedness_uses.len(), 2);
        assert!(
            report.layouts[0]
                .conflicts
                .iter()
                .any(|c| c.kind == "signedness_conflict")
        );
        assert!(text.contains("Conflict [signedness_conflict]"), "{text}");

        // 5. Excluded conflicting incoming base join.
        let changed = dir.path().join(format!("changed_{tag}.bin"));
        fs::write(&changed, changed_base_conflict(pe)).unwrap();
        let report = query_types_json(&changed);
        let text = ok(&[arg(&changed), "types"]);
        assert!(report.layouts.is_empty());
        assert_eq!(report.excluded_sites.len(), 1);
        assert!(
            report.excluded_sites[0]
                .reason
                .contains("Conflicting incoming bases")
        );
        assert!(
            text.contains("Excluded") && text.contains("Conflicting incoming bases"),
            "{text}"
        );

        // 6. Skipped ABI slot #1 is preserved (slots remain #2 and #3).
        let skipped = dir.path().join(format!("skipped_{tag}.bin"));
        fs::write(&skipped, skipped_param_abi(pe)).unwrap();
        let report = query_types_json(&skipped);
        let text = ok(&[arg(&skipped), "types"]);
        let slots: Vec<usize> = report.signature.parameters.iter().map(|p| p.slot).collect();
        assert_eq!(slots, vec![2, 3]);
        assert!(
            text.contains("#2") && text.contains("#3") && !text.contains("  #1  "),
            "{text}"
        );
    }
}

#[test]
fn project_type_decisions_survive_reopen_reanalysis_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("ambig.elf");
    let db = dir.path().join("first.revium");
    let same_db = dir.path().join("same.revium");
    let other_fixture = dir.path().join("other.elf");
    let other_db = dir.path().join("other.revium");
    let export_path = dir.path().join("decisions.json");

    fs::write(&fixture, ambiguous_struct_or_array(false)).unwrap();
    fs::write(&other_fixture, fixed_struct_copy(false)).unwrap();

    let snap = import(&fixture, &db);
    let same_snap = import(&fixture, &same_db);
    assert_eq!(snap, same_snap);
    let other_snap = import(&other_fixture, &other_db);
    assert_ne!(snap, other_snap);

    // Confirm reopen/reanalysis never depends on the original input file.
    fs::remove_file(&fixture).unwrap();

    let (initial, _) = inspect_types_json(&db);
    let root = format!("{:#x}", initial.root);
    assert!(initial.analyst_decisions.is_empty());

    // Save first type decision.
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root,
        "set-type",
        "layout:rdi",
        "struct",
    ]);

    let (after_set, raw_after_set) = inspect_types_json(&db);
    assert_eq!(
        raw_after_set["analyst_decisions"],
        serde_json::json!([{"target": "layout:rdi", "spec": "struct"}])
    );
    // Original inferred ambiguity and both proposals must remain intact.
    let lay = &after_set.layouts[0];
    let kinds: Vec<&str> = lay.kind_proposals.iter().map(|k| k.kind.as_str()).collect();
    assert_eq!(kinds, vec!["struct", "array"]);
    assert!(lay.conflicts.iter().any(|c| c.kind == "struct_or_array"));

    let human_types = ok(&[arg(&db), "inspect", "types"]);
    assert!(
        human_types.contains("Analyst decision  layout:rdi = struct"),
        "{human_types}"
    );
    let shown = show(&db);
    assert!(shown.contains("Type decision"), "{shown}");
    assert!(shown.contains("layout:rdi = struct"), "{shown}");

    // Override with a second decision, then undo -> restores `struct`.
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "1",
        &root,
        "set-type",
        "layout:rdi",
        "array<u32>",
    ]);
    let (after_override, _) = inspect_types_json(&db);
    assert_eq!(after_override.analyst_decisions.len(), 1);
    assert_eq!(after_override.analyst_decisions[0].spec, "array<u32>");

    ok(&[arg(&db), "edit", &snap, "2", &root, "undo"]);
    let (after_undo_override, _) = inspect_types_json(&db);
    assert_eq!(after_undo_override.analyst_decisions.len(), 1);
    assert_eq!(after_undo_override.analyst_decisions[0].spec, "struct");

    // Reset decision -> empty, then undo -> restores `struct`.
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "3",
        &root,
        "reset-type-decision",
        "layout:rdi",
    ]);
    let (after_reset, _) = inspect_types_json(&db);
    assert!(after_reset.analyst_decisions.is_empty());

    ok(&[arg(&db), "edit", &snap, "4", &root, "undo"]);
    let (after_undo_reset, _) = inspect_types_json(&db);
    assert_eq!(after_undo_reset.analyst_decisions.len(), 1);
    assert_eq!(after_undo_reset.analyst_decisions[0].spec, "struct");

    // Export and apply to a project with the identical snapshot -> succeeds.
    ok(&[arg(&db), "export", arg(&export_path)]);
    ok(&[arg(&same_db), "apply", &snap, "0", arg(&export_path)]);
    let (applied, _) = inspect_types_json(&same_db);
    assert_eq!(applied.analyst_decisions.len(), 1);
    assert_eq!(applied.analyst_decisions[0].target, "layout:rdi");
    assert_eq!(applied.analyst_decisions[0].spec, "struct");
    assert!(
        applied.layouts[0]
            .conflicts
            .iter()
            .any(|c| c.kind == "struct_or_array")
    );

    // Apply onto a project with different binary bytes -> fails cleanly.
    rejected(&[arg(&other_db), "apply", &other_snap, "0", arg(&export_path)]);
    let (untouched, _) = inspect_types_json(&other_db);
    assert!(untouched.analyst_decisions.is_empty());

    ok(&[arg(&db), "verify"]);
    ok(&[arg(&same_db), "verify"]);
    ok(&[arg(&other_db), "verify"]);
}

#[test]
fn v3_project_upgrades_to_v4_preserving_original_for_type_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("ambig.elf");
    let v3_db = dir.path().join("legacy_v3.revium");
    let v4_db = dir.path().join("upgraded_v4.revium");

    fs::write(&fixture, ambiguous_struct_or_array(false)).unwrap();
    let snap = import(&fixture, &v3_db);
    let (initial, _) = inspect_types_json(&v3_db);
    let root = format!("{:#x}", initial.root);

    // Seed prior note and v3-compatible edit before downgrading user_version to 3.
    ok(&[arg(&v3_db), "note", &snap, &root, "legacy-v3-note"]);
    ok(&[
        arg(&v3_db),
        "edit",
        &snap,
        "0",
        &root,
        "annotate",
        "legacy-v3-field-note",
    ]);

    // In SQLite's database header, PRAGMA user_version is a big-endian u32 at offset 60..64.
    let mut raw_db = fs::read(&v3_db).unwrap();
    assert_eq!(&raw_db[60..64], &5u32.to_be_bytes());
    raw_db[60..64].copy_from_slice(&3u32.to_be_bytes());
    fs::write(&v3_db, &raw_db).unwrap();

    // v3 refuses v4-only type decisions.
    rejected(&[
        arg(&v3_db),
        "edit",
        &snap,
        "1",
        &root,
        "set-type",
        "layout:rdi",
        "struct",
    ]);

    // Upgrade produces a verified v4 copy without mutating the v3 source file.
    ok(&[arg(&v3_db), "upgrade", arg(&v4_db)]);
    assert_eq!(fs::read(&v3_db).unwrap(), raw_db);
    ok(&[arg(&v4_db), "verify"]);

    let shown_v4 = show(&v4_db);
    assert!(
        shown_v4.contains("legacy-v3-note") && shown_v4.contains("legacy-v3-field-note"),
        "{shown_v4}"
    );

    // Upgraded v4 accepts type decisions while retaining inferred conflicts.
    ok(&[
        arg(&v4_db),
        "edit",
        &snap,
        "1",
        &root,
        "set-type",
        "layout:rdi",
        "struct",
    ]);
    let (upgraded_types, _) = inspect_types_json(&v4_db);
    assert_eq!(upgraded_types.analyst_decisions.len(), 1);
    assert_eq!(upgraded_types.analyst_decisions[0].target, "layout:rdi");
    assert_eq!(upgraded_types.analyst_decisions[0].spec, "struct");
    assert!(
        upgraded_types.layouts[0]
            .conflicts
            .iter()
            .any(|c| c.kind == "struct_or_array")
    );
    ok(&[arg(&v4_db), "verify"]);
}

#[cfg(feature = "extensions")]
fn run_query(view_path: &Path, grant: &str, requests: &[Value]) -> Vec<Value> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(view_path), "query", "--grant", grant])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[cfg(feature = "extensions")]
#[test]
fn prepared_types_view_and_mcp_expose_provenance_and_decisions() {
    use revium_view::{View, digest};
    use serde_json::json;
    use std::collections::BTreeSet;

    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("ambig.elf");
    let db = dir.path().join("project.revium");
    let types_view_path = dir.path().join("types.view");
    let plain_view_path = dir.path().join("plain.view");

    fs::write(&fixture, ambiguous_struct_or_array(false)).unwrap();
    let snap = import(&fixture, &db);
    let (initial, _) = inspect_types_json(&db);
    let root = format!("{:#x}", initial.root);

    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root,
        "set-type",
        "layout:rdi",
        "struct",
    ]);

    ok(&[arg(&db), "prepare", arg(&types_view_path), "--types"]);
    ok(&[arg(&db), "prepare", arg(&plain_view_path)]);

    // Default projection must never leak type_decision or analyst decision text.
    let plain_bytes = fs::read(&plain_view_path).unwrap();
    let plain_text = String::from_utf8(plain_bytes.clone()).unwrap();
    assert!(
        !plain_text.contains("type_decision") && !plain_text.contains("layout:rdi = struct"),
        "plain view leaked analyst type decision: {plain_text}"
    );
    let plain_grant = digest(&plain_bytes);
    let plain_replies = run_query(
        &plain_view_path,
        &plain_grant,
        &[json!({"name": "describe_view", "arguments": {}})],
    );
    let plain_omitted = plain_replies[0]["omitted"].as_array().unwrap();
    assert!(
        plain_omitted.iter().any(|v| v == "edit_history"),
        "plain view should omit edit_history: {plain_omitted:?}"
    );

    // --types projection decodes cleanly with complete provenance ordering.
    let types_bytes = fs::read(&types_view_path).unwrap();
    let view = View::decode(&types_bytes).unwrap();
    let mut seen_ids = BTreeSet::new();
    for rec in &view.records {
        for parent in &rec.parents {
            assert!(
                seen_ids.contains(parent),
                "record {} references parent {} before it appears",
                rec.id,
                parent
            );
        }
        seen_ids.insert(rec.id.clone());
    }
    for kind in [
        "signature",
        "type_layout",
        "type_field",
        "type_conflict",
        "type_decision",
    ] {
        assert!(
            view.records.iter().any(|r| r.kind == kind),
            "missing record kind `{kind}` in prepared types view"
        );
    }

    // Query interface exposes bounded conflict and decision records and updates `omitted`.
    let types_grant = digest(&types_bytes);
    let replies = run_query(
        &types_view_path,
        &types_grant,
        &[
            json!({"name": "describe_view", "arguments": {}}),
            json!({
                "name": "list_entities",
                "arguments": {
                    "view": types_grant,
                    "snapshot": snap,
                    "kind": "type_conflict",
                }
            }),
            json!({
                "name": "list_entities",
                "arguments": {
                    "view": types_grant,
                    "snapshot": snap,
                    "kind": "type_decision",
                }
            }),
        ],
    );
    assert_eq!(replies.len(), 3);

    let omitted = replies[0]["omitted"].as_array().unwrap();
    assert!(
        !omitted.iter().any(|v| v == "edit_history"),
        "types view with decisions must not list edit_history as omitted: {omitted:?}"
    );

    let conflicts = replies[1]["records"].as_array().unwrap();
    assert!(!conflicts.is_empty());
    assert!(
        conflicts
            .iter()
            .any(|r| r["text"].as_str().unwrap().contains("struct_or_array")),
        "expected struct_or_array conflict in {conflicts:?}"
    );

    let decisions = replies[2]["records"].as_array().unwrap();
    assert_eq!(decisions.len(), 1);
    assert!(
        decisions[0]["text"]
            .as_str()
            .unwrap()
            .contains("layout:rdi = struct"),
        "unexpected decision record: {:?}",
        decisions[0]
    );
}
