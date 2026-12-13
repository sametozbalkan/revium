//! Diagnostic only. Compare local Rust mapping with the full supervised CLI path.
#![forbid(unsafe_code)]
use std::{env, fs, hint::black_box, io::Write, process::Command, time::Instant};

fn main() {
    let exe = env::args_os().nth(1).expect("path to revium");
    let rows: Vec<u32> = (0..4000).map(|i| 3 + i % 2).collect();
    let path = format!("target/field-batch-{}.json", std::process::id());
    let mut file = fs::File::create_new(&path).unwrap();
    write!(file, "{rows:?}").unwrap();
    drop(file);
    let mut native = 0;
    let mut external = 0;
    for _ in 0..25 {
        let start = Instant::now();
        let tags: Vec<_> = black_box(&rows)
            .iter()
            .map(|v| match v {
                3 => 21,
                4 => 22,
                _ => 0,
            })
            .collect();
        native += start.elapsed().as_nanos();
        let start = Instant::now();
        let result = Command::new(&exe)
            .args(["sdk/fields.json", "provider-test", &path])
            .output()
            .unwrap();
        external += start.elapsed().as_nanos();
        assert!(result.status.success());
        let expected = format!("{tags:?}").replace(' ', "");
        assert_eq!(String::from_utf8(result.stdout).unwrap().trim(), expected);
    }
    fs::remove_file(path).unwrap();
    println!("100000 rows, 25 cold invocations. Rust {native} ns, supervised CLI {external} ns");
}
