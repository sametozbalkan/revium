//! Development measurement for fixed, passive graphs. Never executes input bytes.
#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;
use revium_analysis::Image;
use std::{hint::black_box, time::Instant};
fn main() -> anyhow::Result<()> {
    for choices in [32, 256, 1023] {
        let bytes = support::preview::wide_specimen(choices);
        let image = Image::parse(&bytes)?;
        let mut build = Vec::new();
        let mut queries = Vec::new();
        for i in 0..45 {
            let start = Instant::now();
            let graph = black_box(&image).structure(None)?;
            let split = start.elapsed();
            assert_eq!(graph.blocks.len(), choices * 2 + 1);
            assert_eq!(graph.edges.len(), choices * 3);
            let lookup = Instant::now();
            let mut count = 0;
            for &va in graph.lines.keys() {
                count +=
                    graph.incoming(black_box(va)).count() + graph.outgoing(black_box(va)).count();
            }
            let elapsed = lookup.elapsed();
            assert_eq!(count, choices * 6);
            if i >= 4 {
                build.push(split.as_micros());
                queries.push(elapsed.as_micros());
            }
        }
        build.sort_unstable();
        queries.sort_unstable();
        println!(
            "{} blocks   build us {}/{}   queries us {}/{}   (median/p95)",
            choices * 2 + 1,
            build[20],
            build[38],
            queries[20],
            queries[38]
        );
    }
    Ok(())
}
