//! Deterministic spatial/interval index for visible desktop CFG routes.
//!
//! Each route spans a closed vertical block-row interval `[min(from, to), max(from, to)]`.
//! An implicit balanced binary interval tree over the `lo`-sorted spans carries each
//! subtree's maximum endpoint `max_hi`, giving `O(log E + K)` visibility queries even
//! when crossing routes span the entire graph with both endpoints outside the viewport.
use revium_analysis::structure::{Kind, Structure};
use std::ops::{Deref, Range};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Route {
    pub(super) from: usize,
    pub(super) to: usize,
    pub(super) slot: usize,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteSpan {
    lo: usize,
    hi: usize,
    route_idx: usize,
    max_hi: usize,
}

#[derive(Debug, Default, Clone)]
pub(super) struct RouteIndex {
    routes: Vec<Route>,
    spans: Vec<RouteSpan>,
}

fn fill_max_hi(nodes: &mut [RouteSpan]) -> usize {
    if nodes.is_empty() {
        return 0;
    }
    let mid = nodes.len() / 2;
    let (left, rest) = nodes.split_at_mut(mid);
    let (root, right) = rest.split_first_mut().expect("non-empty right partition");
    let left_max = fill_max_hi(left);
    let right_max = fill_max_hi(right);
    let max_hi = root.hi.max(left_max).max(right_max);
    root.max_hi = max_hi;
    max_hi
}

impl RouteIndex {
    /// Build a canonical route index from a list of routes.
    pub(super) fn from_routes(routes: Vec<Route>) -> Self {
        let mut spans: Vec<RouteSpan> = routes
            .iter()
            .enumerate()
            .map(|(route_idx, r)| RouteSpan {
                lo: r.from.min(r.to),
                hi: r.from.max(r.to),
                route_idx,
                max_hi: 0,
            })
            .collect();
        spans.sort_unstable_by_key(|s| (s.lo, s.hi, s.route_idx));
        fill_max_hi(&mut spans);
        Self { routes, spans }
    }

    /// Build a canonical route index from a decoded [`Structure`].
    pub(super) fn from_graph(graph: &Structure) -> Self {
        let mut list = Vec::new();
        for (from, block) in graph.blocks.iter().enumerate() {
            for (slot, e) in graph
                .outgoing(block.last)
                .filter(|e| e.kind != Kind::Data)
                .enumerate()
            {
                if let Some(to) =
                    e.to.and_then(|v| graph.blocks.binary_search_by_key(&v, |b| b.start).ok())
                {
                    list.push(Route {
                        from,
                        to,
                        slot,
                        kind: e.kind,
                    });
                }
            }
        }
        Self::from_routes(list)
    }

    /// Query all route indices intersecting the half-open row viewport `rows`,
    /// including crossing routes whose endpoints are both outside `rows`.
    /// Results are returned in ascending canonical insertion order to preserve
    /// painter Z-order and interactive widget ID stability.
    pub(super) fn visible_indices(&self, rows: Range<usize>) -> Vec<usize> {
        if rows.is_empty() || self.spans.is_empty() {
            return Vec::new();
        }
        let q_lo = rows.start;
        let q_hi = rows.end - 1;
        let mut stack = Vec::with_capacity(64);
        stack.push((0usize, self.spans.len()));
        let mut out = Vec::new();
        while let Some((l, r)) = stack.pop() {
            if l >= r {
                continue;
            }
            let mid = l + (r - l) / 2;
            let node = self.spans[mid];
            if node.max_hi < q_lo {
                continue;
            }
            if node.lo <= q_hi && node.hi >= q_lo {
                out.push(node.route_idx);
            }
            if mid > l {
                let l_mid = l + (mid - l) / 2;
                if self.spans[l_mid].max_hi >= q_lo {
                    stack.push((l, mid));
                }
            }
            if node.lo <= q_hi && mid + 1 < r {
                let r_mid = (mid + 1) + (r - (mid + 1)) / 2;
                if self.spans[r_mid].max_hi >= q_lo {
                    stack.push((mid + 1, r));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Reference full linear scan over all routes for equivalence testing.
    #[cfg(test)]
    pub(super) fn visible_indices_linear(&self, rows: Range<usize>) -> Vec<usize> {
        if rows.is_empty() {
            return Vec::new();
        }
        self.routes
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| {
                let lo = e.from.min(e.to);
                let hi = e.from.max(e.to);
                (lo < rows.end && hi >= rows.start).then_some(idx)
            })
            .collect()
    }
}

impl Deref for RouteIndex {
    type Target = [Route];

    fn deref(&self) -> &[Route] {
        &self.routes
    }
}

pub(super) fn routes(graph: &Structure) -> RouteIndex {
    RouteIndex::from_graph(graph)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::support;
    use revium_analysis::Image;
    use std::{hint::black_box, time::Instant};

    fn edge(from: usize, to: usize, slot: usize, kind: Kind) -> Route {
        Route {
            from,
            to,
            slot,
            kind,
        }
    }

    #[test]
    fn empty_graph_and_empty_viewport_return_no_routes() {
        let empty = RouteIndex::from_routes(Vec::new());
        assert!(empty.is_empty());
        assert_eq!(empty.visible_indices(0..10), Vec::<usize>::new());
        assert_eq!(empty.visible_indices(0..0), Vec::<usize>::new());

        let single = RouteIndex::from_routes(vec![edge(0, 5, 0, Kind::Jump)]);
        assert_eq!(single.visible_indices(3..3), Vec::<usize>::new());
        assert_eq!(
            single.visible_indices(Range { start: 5, end: 2 }),
            Vec::<usize>::new()
        );
        assert_eq!(single.visible_indices_linear(3..3), Vec::<usize>::new());
    }

    #[test]
    fn equivalence_covers_self_loops_crossing_boundaries_and_multi_slot() {
        let routes = vec![
            // Self-loop at row 5
            edge(5, 5, 0, Kind::Taken),
            // Adjacent forward and backward
            edge(4, 5, 0, Kind::Next),
            edge(6, 5, 1, Kind::Jump),
            // Entering from above, exiting below
            edge(1, 5, 0, Kind::Jump),
            edge(5, 9, 1, Kind::Next),
            // Crossing routes in both directions (both endpoints offscreen for 4..7)
            edge(0, 12, 0, Kind::Jump),
            edge(12, 0, 1, Kind::Taken),
            // Exact boundary routes relative to 4..7 (inclusive rows 4, 5, 6)
            edge(0, 3, 0, Kind::Next),  // hi == start - 1 (excluded)
            edge(0, 4, 0, Kind::Next),  // hi == start (included)
            edge(6, 10, 0, Kind::Next), // lo == end - 1 (included)
            edge(7, 10, 0, Kind::Next), // lo == end (excluded)
            // Multi-slot routes leaving the same block
            edge(5, 2, 2, Kind::Taken),
            edge(5, 11, 3, Kind::Jump),
            edge(5, 6, 4, Kind::Next),
        ];
        let index = RouteIndex::from_routes(routes);

        // Verify exact crossing routes at 4..7
        let crossing = index.visible_indices(4..7);
        assert_eq!(crossing, index.visible_indices_linear(4..7));
        assert!(crossing.contains(&5), "forward crossing route 0->12");
        assert!(crossing.contains(&6), "backward crossing route 12->0");
        assert!(!crossing.contains(&7), "boundary hi==start-1 excluded");
        assert!(crossing.contains(&8), "boundary hi==start included");
        assert!(crossing.contains(&9), "boundary lo==end-1 included");
        assert!(!crossing.contains(&10), "boundary lo==end excluded");

        // Exhaustive equivalence over every possible viewport range in 0..=13
        for start in 0..=13 {
            for end in start..=13 {
                assert_eq!(
                    index.visible_indices(start..end),
                    index.visible_indices_linear(start..end),
                    "mismatch for viewport {start}..{end}"
                );
            }
        }
    }

    #[test]
    fn wide_specimen_matches_full_scan_across_scrolled_viewports() {
        let bytes = support::preview::wide_specimen(1023);
        let graph = Image::parse(&bytes).unwrap().structure(None).unwrap();
        let index = RouteIndex::from_graph(&graph);
        assert_eq!(index.len(), 3069);

        let total = graph.blocks.len();
        for start in (0..total).step_by(37) {
            for width in [1usize, 2, 10, 25, 100] {
                let end = (start + width).min(total);
                let got = index.visible_indices(start..end);
                let expected = index.visible_indices_linear(start..end);
                assert_eq!(got, expected, "wide specimen mismatch at {start}..{end}");
            }
        }
        // Specific crossing check near the middle of the specimen.
        let shown = 1000..1002;
        let vis = index.visible_indices(shown.clone());
        assert_eq!(vis, index.visible_indices_linear(shown.clone()));
        assert_eq!(
            vis.iter()
                .filter(|&&idx| {
                    let e = &index[idx];
                    shown.contains(&e.to) && !shown.contains(&e.from)
                })
                .count(),
            2
        );
    }

    #[test]
    fn heavy_crossing_graph_equivalence_and_query_timing() {
        let blocks = 2500usize;
        let mut list = Vec::with_capacity(blocks * 3);
        // 100 long crossing routes spanning most of the graph in both directions.
        for i in 0..100usize {
            list.push(edge(i, blocks - 1 - i, 0, Kind::Jump));
            list.push(edge(blocks - 1 - i, i, 1, Kind::Taken));
        }
        // Local fallthrough + branch edges across all 2,500 blocks.
        for i in 0..(blocks - 1) {
            list.push(edge(i, i + 1, 0, Kind::Next));
            if i % 3 == 0 && i + 7 < blocks {
                list.push(edge(i, i + 7, 1, Kind::Taken));
            }
        }
        // Sparse medium-range edges.
        for i in (0..blocks - 300).step_by(17) {
            list.push(edge(i, i + 250, 2, Kind::Jump));
        }
        let index = RouteIndex::from_routes(list);
        assert!(index.len() > 3500);

        // Exact equivalence across scrolled viewports including the middle where all
        // 200 crossing routes pass through with both endpoints offscreen.
        for start in (0..blocks).step_by(53) {
            let end = (start + 12).min(blocks);
            assert_eq!(
                index.visible_indices(start..end),
                index.visible_indices_linear(start..end),
                "stress mismatch at {start}..{end}"
            );
        }

        let mid = 1240..1252;
        let mid_vis = index.visible_indices(mid.clone());
        let crossing_count = mid_vis
            .iter()
            .filter(|&&idx| {
                let e = &index[idx];
                (e.from < mid.start && e.to >= mid.end) || (e.to < mid.start && e.from >= mid.end)
            })
            .count();
        assert!(
            crossing_count >= 200,
            "expected >=200 crossing routes, got {crossing_count}"
        );

        // Compare indexed vs linear scan query times over 200 iterations.
        const ITERS: usize = 200;
        let t_idx = Instant::now();
        let mut checksum_idx = 0usize;
        for step in 0..ITERS {
            let s = (step * 11) % (blocks - 16);
            checksum_idx ^= index.visible_indices(black_box(s..s + 12)).len();
        }
        let elapsed_idx = t_idx.elapsed();

        let t_lin = Instant::now();
        let mut checksum_lin = 0usize;
        for step in 0..ITERS {
            let s = (step * 11) % (blocks - 16);
            checksum_lin ^= index.visible_indices_linear(black_box(s..s + 12)).len();
        }
        let elapsed_lin = t_lin.elapsed();
        assert_eq!(checksum_idx, checksum_lin);
        eprintln!(
            "RouteIndex stress ({} blocks, {} routes, {} crossing @ mid): indexed={:?} vs linear={:?} ({ITERS} queries)",
            blocks,
            index.len(),
            crossing_count,
            elapsed_idx,
            elapsed_lin
        );
    }

    #[test]
    fn diagram_renders_heavy_crossing_graph_cleanly_under_load() {
        use crate::desktop::{self, Mode, Workbench};
        use eframe::egui::{CentralPanel, Context, Pos2, RawInput, Rect, vec2};
        use revium_project::{Journal, Manifest, Project};

        let bytes = support::preview::wide_specimen(1023);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wide.revium");
        let mut wire = Vec::new();
        crate::render::render(None, &bytes, &mut wire).unwrap();
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes).unwrap()).unwrap();
        let db = Project::open(&path).unwrap();
        let view = db.load(None).unwrap();
        let mut app = Workbench::new(
            "Wide".into(),
            db,
            view,
            Journal::default(),
            Image::parse(&bytes).unwrap().explain(None).unwrap(),
        );
        app.mode = Mode::Graph;
        let ctx = Context::default();
        desktop::theme(&ctx);
        let input = || RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
            ..Default::default()
        };
        let _ = ctx.run(input(), |ctx| {
            CentralPanel::default().show(ctx, |ui| app.diagram(ui));
        });
        let start = Instant::now();
        for _ in 0..10 {
            let _ = ctx.run(input(), |ctx| {
                CentralPanel::default().show(ctx, |ui| app.diagram(ui));
            });
        }
        let avg_ms = start.elapsed().as_secs_f64() * 100.0;
        eprintln!(
            "Workbench::diagram wide_specimen(1023) ({} blocks, {} routes): avg {:.3} ms/frame over 10 frames",
            app.graph.blocks.len(),
            app.routes.len(),
            avg_ms
        );
    }
}
