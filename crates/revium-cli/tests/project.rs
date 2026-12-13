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
        .set_len(200 * 1024 * 1024)
        .unwrap();
    let result = run(&[arg(&path), "import", arg(&db)]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("max size"));
    assert_eq!(snapshot(&show(&db)), A0);
    assert_eq!(ok(&[arg(&db), "history"]).lines().count(), 1);
}
