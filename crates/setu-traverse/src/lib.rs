//! Minimal point-in-time transitive traversal over a segment.
//!
//! Generic over predicate ids: the caller names the predicate; nothing here
//! knows what it means.

use setu_segment::{NodeKind, NodeRef, Segment};

/// One traversed edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    /// Source node.
    pub src: NodeRef,
    /// Destination node.
    pub dst: NodeRef,
    /// Local edge id in the segment (for provenance lookups).
    pub eid: u64,
}

/// A chain of hops from the start node. Every chain with at least one hop is
/// reported, so a node reached through two routes appears as the end of two
/// chains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    /// The hops, first to last.
    pub hops: Vec<Hop>,
}

impl Chain {
    /// The node the chain ends at.
    #[must_use]
    pub fn end(&self) -> Option<NodeRef> {
        self.hops.last().map(|h| h.dst)
    }

    /// The nodes visited: the start followed by every hop destination.
    #[must_use]
    pub fn nodes(&self) -> Vec<NodeRef> {
        self.hops
            .first()
            .map(|h| h.src)
            .into_iter()
            .chain(self.hops.iter().map(|h| h.dst))
            .collect()
    }
}

/// Transitive closure over out-edges of `pred` from `start`, keeping only
/// edges whose valid time contains `at` (days since 1970-01-01), up to
/// `max_depth` hops. Returns every simple chain (no node repeated) in
/// depth-first order over the segment's canonical edge order, so the result
/// is deterministic. Only entity destinations are followed.
#[must_use]
pub fn closure(seg: &Segment, start: NodeRef, pred: u16, at: i32, max_depth: u32) -> Vec<Chain> {
    let mut out = Vec::new();
    let mut path: Vec<Hop> = Vec::new();
    let mut seen = vec![start];
    walk(seg, pred, at, max_depth, &mut path, &mut seen, &mut out);
    out
}

fn walk(
    seg: &Segment,
    pred: u16,
    at: i32,
    max_depth: u32,
    path: &mut Vec<Hop>,
    seen: &mut Vec<NodeRef>,
    out: &mut Vec<Chain>,
) {
    if u32::try_from(path.len()).unwrap_or(u32::MAX) >= max_depth {
        return;
    }
    let cur = *seen.last().expect("seen starts non-empty");
    let mut done: Vec<NodeRef> = Vec::new();
    for eid in seg.out_edges(cur, pred) {
        let dst = seg.dst(eid);
        // Several supports of one fact give several rows; follow it once.
        if dst.kind() != NodeKind::Entity || !seg.visible(eid, at) || done.contains(&dst) {
            continue;
        }
        done.push(dst);
        if seen.contains(&dst) {
            continue;
        }
        path.push(Hop { src: cur, dst, eid });
        out.push(Chain { hops: path.clone() });
        seen.push(dst);
        walk(seg, pred, at, max_depth, path, seen, out);
        seen.pop();
        path.pop();
    }
}
