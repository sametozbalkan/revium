#![cfg(feature = "extensions")]
#[path = "../../revium-analysis/tests/support/mod.rs"]
mod support;
use revium_view::{View, digest};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn sdk(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk")
        .join(name)
}
fn run(root: &Path, args: &[&str], success: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_revium"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.success(),
        success,
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn fixture(root: &Path) {
    fs::write(root.join("demo.elf"), support::preview::elf_specimen()).unwrap();
    run(root, &["demo.elf", "import", "project.revium"], true);
}
#[test]
fn providers_are_explicit_deterministic_and_never_required_at_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fixture(root);
    let project = fs::read(root.join("project.revium")).unwrap();
    for (name, expected) in [("origins", "[11,12,11]"), ("fields", "[21,22,21]")] {
        let result = run(
            root,
            &[
                sdk(&format!("{name}.json")).to_str().unwrap(),
                "provider-test",
                sdk(&format!("{name}.batch.json")).to_str().unwrap(),
            ],
            true,
        );
        assert_eq!(result.trim(), expected);
    }
    for file in ["first", "repeat"] {
        run(
            root,
            &[
                "project.revium",
                "prepare",
                file,
                "--provider",
                sdk("origins.json").to_str().unwrap(),
                "--provider",
                sdk("fields.json").to_str().unwrap(),
            ],
            true,
        );
    }
    let bytes = fs::read(root.join("first")).unwrap();
    assert_eq!(bytes, fs::read(root.join("repeat")).unwrap());
    let mut v = View::decode(&bytes).unwrap();
    assert_eq!(v.providers.len(), 2);
    assert_eq!(
        v.groups()[v.providers[0].as_str()]["Symbol-backed candidate"],
        2
    );
    assert_eq!(v.groups()[v.providers[1].as_str()]["Four-byte field"], 1);
    let tags: Vec<_> = v
        .records
        .iter()
        .filter(|r| r.kind == "proposal")
        .map(|r| (r.text.as_str(), r.parents.len()))
        .collect();
    assert_eq!(
        tags,
        [
            ("Symbol-backed candidate", 1),
            ("Symbol-backed candidate", 1),
            ("Four-byte field", 1)
        ]
    );
    run(root, &["project.revium", "prepare", "native"], true);
    v.providers.clear();
    v.records.retain(|r| r.producer == "native");
    assert_eq!(fs::read(root.join("native")).unwrap(), v.encode().unwrap());
    assert_eq!(project, fs::read(root.join("project.revium")).unwrap());
    run(root, &["project.revium", "verify"], true);
    run(root, &["first", "mcp", "--grant", "incorrect"], false);
    run(root, &["project.revium", "prepare", "first"], false);
    assert_eq!(bytes, fs::read(root.join("first")).unwrap());
}

#[test]
fn later_private_edits_never_change_a_pinned_grant() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fixture(root);
    run(root, &["project.revium", "prepare", "pinned"], true);
    let bytes = fs::read(root.join("pinned")).unwrap();
    let session = revium_view::Session::open(&bytes, &digest(&bytes), 60).unwrap();
    let before = session.call("describe_view", json!({})).unwrap();
    let id = before["snapshot"].as_str().unwrap();
    run(
        root,
        &[
            "project.revium",
            "note",
            id,
            "0x400108",
            "PRIVATE_MARKER_NOTE",
        ],
        true,
    );
    run(
        root,
        &[
            "project.revium",
            "edit",
            id,
            "0",
            "0x400108",
            "annotate",
            "PRIVATE_MARKER_HISTORY",
        ],
        true,
    );
    run(root, &["project.revium", "prepare", "later"], true);
    let later = fs::read_to_string(root.join("later")).unwrap();
    assert!(!later.contains("PRIVATE_MARKER") && !later.contains("project.revium"));
    assert_eq!(View::decode(later.as_bytes()).unwrap().revision, "1");
    assert_eq!(session.call("describe_view", json!({})).unwrap(), before);
    assert_eq!(
        session.call(
            "list_entities",
            json!({"view":digest(later.as_bytes()),"snapshot":id})
        ),
        Err("OUT_OF_SCOPE")
    );
}

fn package(root: &Path, code: &str) {
    let mut spec: Value = serde_json::from_slice(&fs::read(sdk("origins.json")).unwrap()).unwrap();
    spec["sha256"] = json!(digest(code.as_bytes()));
    fs::write(root.join("test.json"), spec.to_string()).unwrap();
    fs::write(root.join("test.wat"), code).unwrap();
}

#[test]
fn invalid_components_cannot_publish_partial_records() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fixture(root);
    let code = fs::read_to_string(sdk("origins.wat")).unwrap();
    for invalid in [
        code.replace("(i32.const 10)", "(i32.const 99)"),
        code.replace("1 1)", "2 2)"),
        code.replace(
            "(local.get $len))\n      (local.set",
            "(i32.const 0))\n      (local.set",
        ),
        code.replace("(br_if $done", "(br $next) (br_if $done"),
        code.replace("(br_if $done", "unreachable (br_if $done"),
        code.replacen("(component", "(component (import \"clock\" (func))", 1),
    ] {
        assert_ne!(invalid, code);
        package(root, &invalid);
        run(
            root,
            &[
                "project.revium",
                "prepare",
                "denied",
                "--provider",
                sdk("fields.json").to_str().unwrap(),
                "--provider",
                "test.json",
            ],
            false,
        );
        assert!(!root.join("denied").exists());
    }
    package(root, &code);
    fs::write(root.join("test.wat"), "changed").unwrap();
    run(
        root,
        &[
            "test.json",
            "provider-test",
            sdk("origins.batch.json").to_str().unwrap(),
        ],
        false,
    );
    run(root, &["project.revium", "verify"], true);
}

#[test]
fn enforce_batch_and_capability_limits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for (class, rows, ok) in [
        (3, 0, true),
        (3, 4096, true),
        (4, 4097, false),
        (1, 1, false),
    ] {
        fs::write(root.join("batch"), json!(vec![class; rows]).to_string()).unwrap();
        let out = run(
            root,
            &[
                sdk("fields.json").to_str().unwrap(),
                "provider-test",
                "batch",
            ],
            ok,
        );
        if ok {
            assert_eq!(
                serde_json::from_str::<Vec<u32>>(&out).unwrap(),
                vec![21; rows]
            )
        }
    }
}

#[test]
fn simplified_view_has_its_own_grant_and_preserves_each_parent() {
    for pe in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let bytes = support::preview::leaf(pe);
        fs::write(root.join("leaf"), &bytes).unwrap();
        run(root, &["leaf", "import", "leaf.revium"], true);
        run(root, &["leaf.revium", "prepare", "standard"], true);
        run(
            root,
            &["leaf.revium", "prepare", "simplified", "--c-like"],
            true,
        );
        let baseline = fs::read(root.join("standard")).unwrap();
        let revised = fs::read(root.join("simplified")).unwrap();
        assert!(revium_view::Session::open(&revised, &digest(&baseline), 30).is_err());
        let view = View::decode(&revised).unwrap();
        assert!(view.coverage.contains("C-like"));
        let product = view
            .records
            .iter()
            .find(|r| r.kind == "pseudocode" && r.text.contains("^ 0x55u"))
            .unwrap();
        let base = u64::from_str_radix(&view.root[2..], 16).unwrap();
        assert_eq!(
            product.parents,
            [12, 15, 17].map(|n| format!("insn:{:x}", base + n))
        );
        for parent in &product.parents {
            assert!(
                view.records
                    .iter()
                    .any(|r| r.id == *parent && r.span.is_some())
            );
        }
    }
}
