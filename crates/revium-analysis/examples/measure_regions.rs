//! In-process release control on passive owned arithmetic. No input program runs.
#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;
use revium_analysis::{Image, semantics::Flow};
use std::{hint::black_box, time::Instant};
use support::preview::{
    arithmetic, cases, countdown, fields, grid, invariant, latches, leaf, saved_word,
};

fn main() -> anyhow::Result<()> {
    // A single store followed by 119 forward edges and a final load.
    let mut chain = vec![0x89, 0x7c, 0x24, 0xf8];
    for _ in 0..119 {
        chain.extend([0xeb, 0]);
    }
    chain.extend([0x8b, 0x44, 0x24, 0xf8, 0xc3]);
    for (name, bytes, blocks) in [
        ("countdown", countdown(false), 4),
        ("saved word", saved_word(true), 4),
        ("leaf", leaf(false), 3),
        ("grid", grid(false), 5),
        ("latches", latches(true), 6),
        ("fields", fields(false), 1),
        ("cases", cases(true), 5),
        ("invariant", invariant(false), 4),
        ("long chain", arithmetic(false, &chain), 120),
    ] {
        let pe = bytes.starts_with(b"MZ");
        let image = Image::parse(&bytes)?;
        let mut build = vec![];
        let mut projection = vec![];
        for i in 0..111 {
            let start = Instant::now();
            let r = black_box(&image).explain(None)?;
            let elapsed = start.elapsed();
            assert_eq!(r.graph.blocks.len(), blocks);
            assert_eq!(r.covered(), r.graph.lines.len());
            let Flow::Ready(p) = &r.flow else {
                anyhow::bail!("incomplete {name}")
            };
            let display = Instant::now();
            let rows = black_box(p.rows(true));
            let hints = black_box(p.input_hints(pe));
            let projected = display.elapsed();
            assert!(rows.iter().all(|r| !r.origins.is_empty()));
            assert!(!hints.is_empty());
            if i >= 10 {
                build.push(elapsed.as_nanos());
                projection.push(projected.as_nanos());
            }
        }
        build.sort_unstable();
        projection.sort_unstable();
        println!(
            "{name} ({blocks} blocks)  analysis {}/{} ns  rows and inputs {}/{} ns  median/p95",
            build[50], build[95], projection[50], projection[95]
        );
    }
    Ok(())
}
