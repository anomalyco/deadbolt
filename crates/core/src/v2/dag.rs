//! The causal DAG of `Member` frames: placement by hash `deps` plus the author's own `prev`,
//! per-author `(author, seq)` continuity, and each frame's transitive causal past.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::id::DeviceId;

use super::crypto::FrameId;
use super::frame::Frame;

struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn new(bits: usize) -> Self {
        Self {
            words: vec![0u64; bits.div_ceil(64)],
        }
    }
    fn set(&mut self, bit: usize) {
        self.words[bit / 64] |= 1u64 << (bit % 64);
    }
    fn contains(&self, bit: usize) -> bool {
        (self.words[bit / 64] & (1u64 << (bit % 64))) != 0
    }
    fn union_with(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }
    }
    fn intersects(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(other.words.iter())
            .any(|(a, b)| a & b != 0)
    }
}

pub(super) struct DagNode<'a> {
    pub(super) frame: &'a Frame,
    pub(super) depth: u64,
    past: BitSet,
    pub(super) void: bool,
}

impl DagNode<'_> {
    pub(super) fn saw(&self, other_idx: usize) -> bool {
        self.past.contains(other_idx)
    }
}

/// The placed frames in canonical `(depth, id)` order, their id index, and unplaced ids.
pub(super) struct Dag<'a> {
    pub(super) nodes: Vec<DagNode<'a>>,
    pub(super) unplaced: BTreeSet<FrameId>,
    pub(super) index_of: BTreeMap<FrameId, usize>,
}

/// True iff `frame` continues its author's own log: seq 0, or `prev` names the same author's
/// frame at `seq - 1`. Without this a stolen key could sign many frames at unrelated seqs off
/// one old `prev` and never be caught equivocating.
fn continues_own_log(by_id: &BTreeMap<FrameId, &Frame>, frame: &Frame) -> bool {
    let h = frame.header();
    if h.seq == 0 {
        return true;
    }
    by_id.get(&h.prev).is_some_and(|prev| {
        let p = prev.header();
        p.author == h.author && p.seq.checked_add(1) == Some(h.seq)
    })
}

/// Hash `deps` plus, for `seq > 0`, the author's own `prev`.
fn causal_parents(frame: &Frame) -> impl Iterator<Item = &FrameId> {
    let h = frame.header();
    let prev = (h.seq > 0).then_some(&h.prev);
    frame
        .member_body()
        .into_iter()
        .flat_map(|b| b.deps.iter())
        .chain(prev)
}

/// Places every `Member` frame whose `deps` and `prev` are placed and whose `prev` continues
/// its author's log. Nodes start with `void = false`; callers set `void` after applying pins.
pub(super) fn build_dag<'a>(by_id: &BTreeMap<FrameId, &'a Frame>) -> Dag<'a> {
    let eligible: Vec<(FrameId, &'a Frame)> = by_id
        .iter()
        .filter(|(_, frame)| frame.member_body().is_some() && continues_own_log(by_id, frame))
        .map(|(&id, &frame)| (id, frame))
        .collect();
    let n = eligible.len();

    let mut in_degree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut ready = VecDeque::new();

    for (idx, &(_, frame)) in eligible.iter().enumerate() {
        let mut degree = 0usize;
        for dep in causal_parents(frame) {
            degree += 1;
            if let Ok(dep_idx) = eligible.binary_search_by_key(dep, |&(id, _)| id) {
                dependents[dep_idx].push(idx);
            }
        }
        in_degree[idx] = degree;
        if degree == 0 {
            ready.push_back(idx);
        }
    }

    let mut placed = vec![false; n];
    let mut max_parent_depth = vec![0u64; n];
    let mut ordered: Vec<(u64, FrameId, &'a Frame)> = Vec::with_capacity(n);

    while let Some(idx) = ready.pop_front() {
        let depth = max_parent_depth[idx];
        placed[idx] = true;
        let (id, frame) = eligible[idx];
        ordered.push((depth, id, frame));
        let child_depth = depth + 1;
        for &child_idx in &dependents[idx] {
            max_parent_depth[child_idx] = max_parent_depth[child_idx].max(child_depth);
            in_degree[child_idx] -= 1;
            if in_degree[child_idx] == 0 {
                ready.push_back(child_idx);
            }
        }
    }

    let mut unplaced = BTreeSet::new();
    let mut elig_idx = 0;
    for &id in by_id.keys() {
        if elig_idx < n && eligible[elig_idx].0 == id {
            if !placed[elig_idx] {
                unplaced.insert(id);
            }
            elig_idx += 1;
        } else {
            unplaced.insert(id);
        }
    }
    ordered.sort_by_key(|&(depth, id, _)| (depth, id));

    let total = ordered.len();
    let index_of: BTreeMap<FrameId, usize> = ordered
        .iter()
        .enumerate()
        .map(|(idx, &(_, id, _))| (id, idx))
        .collect();
    let mut nodes: Vec<DagNode<'a>> = Vec::with_capacity(total);
    for (depth, _, frame) in ordered {
        let mut past = BitSet::new(total);
        for dep in causal_parents(frame) {
            if let Some(&dep_idx) = index_of.get(dep) {
                past.set(dep_idx);
                past.union_with(&nodes[dep_idx].past);
            }
        }
        nodes.push(DagNode {
            frame,
            depth,
            past,
            void: false,
        });
    }
    Dag {
        nodes,
        unplaced,
        index_of,
    }
}

/// For each placed frame that is a voided fork frame or causally descends from one, the
/// forked authors whose fork it descends from. One pass over the nodes: an author's void
/// frames are a mask, and a node descends from that fork iff its past meets the mask.
pub(super) fn fork_descendants(nodes: &[DagNode<'_>]) -> BTreeMap<FrameId, BTreeSet<DeviceId>> {
    let mut void_by_author: BTreeMap<DeviceId, BitSet> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if node.void {
            void_by_author
                .entry(node.frame.header().author)
                .or_insert_with(|| BitSet::new(nodes.len()))
                .set(idx);
        }
    }
    let mut out: BTreeMap<FrameId, BTreeSet<DeviceId>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        for (author, voids) in &void_by_author {
            if voids.contains(idx) || node.past.intersects(voids) {
                out.entry(node.frame.id()).or_default().insert(*author);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{DeviceSecret, VaultId};
    use crate::v2::crypto::{EpochId, EpochKey, SUITE_X25519_WRAP, WRAP_LEN};
    use crate::v2::frame::{MemberBody, MemberOp, Rewrap};

    fn member_frame(
        secret: &DeviceSecret,
        vault: VaultId,
        seq: u64,
        prev: FrameId,
        mut deps: Vec<FrameId>,
    ) -> Frame {
        if seq > 0 && !deps.contains(&prev) {
            deps.push(prev);
        }
        deps.sort();
        deps.dedup();
        Frame::sign_member(
            secret,
            vault,
            seq,
            prev,
            MemberBody {
                deps,
                op: Some(MemberOp::Rewrap(Rewrap {
                    epoch: EpochId::from_bytes([1u8; 32]),
                    suite: SUITE_X25519_WRAP,
                    wraps: vec![(secret.device_id(), [0u8; WRAP_LEN])],
                })),
                rotate: None,
            },
        )
        .expect("sign member frame")
    }

    #[test]
    fn diamond_depths_and_canonical_order() {
        let vault = VaultId::from_bytes([1u8; 32]);
        let a = DeviceSecret::generate();
        let b = DeviceSecret::generate();
        let c = DeviceSecret::generate();

        let root = member_frame(&a, vault, 0, FrameId::ZERO, vec![]);
        let a1 = member_frame(&a, vault, 1, root.id(), vec![root.id()]);
        let b0 = member_frame(&b, vault, 0, FrameId::ZERO, vec![root.id()]);
        // Depends on both root (depth 0) and a1 (depth 1), plus b0 (depth 1) => depth 2.
        let c0 = member_frame(
            &c,
            vault,
            0,
            FrameId::ZERO,
            vec![root.id(), a1.id(), b0.id()],
        );

        let by_id: BTreeMap<FrameId, &Frame> = [&root, &a1, &b0, &c0]
            .into_iter()
            .map(|f| (f.id(), f))
            .collect();
        let dag = build_dag(&by_id);

        assert!(dag.unplaced.is_empty());
        assert_eq!(dag.nodes.len(), 4);
        assert_eq!(dag.nodes[dag.index_of[&root.id()]].depth, 0);
        assert_eq!(dag.nodes[dag.index_of[&a1.id()]].depth, 1);
        assert_eq!(dag.nodes[dag.index_of[&b0.id()]].depth, 1);
        assert_eq!(dag.nodes[dag.index_of[&c0.id()]].depth, 2);
        // Canonical (depth, id) ordering.
        for pair in dag.nodes.windows(2) {
            assert!((pair[0].depth, pair[0].frame.id()) < (pair[1].depth, pair[1].frame.id()));
        }
        assert!(dag.nodes[dag.index_of[&c0.id()]].saw(dag.index_of[&root.id()]));
        assert!(dag.nodes[dag.index_of[&c0.id()]].saw(dag.index_of[&a1.id()]));
        assert!(dag.nodes[dag.index_of[&c0.id()]].saw(dag.index_of[&b0.id()]));
    }

    #[test]
    fn unplaced_missing_parent_non_continuous_and_non_member() {
        let vault = VaultId::from_bytes([2u8; 32]);
        let a = DeviceSecret::generate();
        let b = DeviceSecret::generate();

        let root = member_frame(&a, vault, 0, FrameId::ZERO, vec![]);
        let missing = FrameId::from_bytes([9u8; 32]);
        let orphan = member_frame(&b, vault, 0, FrameId::ZERO, vec![root.id(), missing]);
        let child_of_orphan = member_frame(&b, vault, 1, orphan.id(), vec![orphan.id()]);
        // Skips seq 1 on author `a`: fails `continues_own_log`.
        let skipped = member_frame(&a, vault, 2, root.id(), vec![root.id()]);
        // Non-Member (Data) frame in `by_id`.
        let data = Frame::seal_data(
            &a,
            vault,
            0,
            FrameId::ZERO,
            EpochId::from_bytes([1u8; 32]),
            &EpochKey::from_bytes([2u8; 32]),
            b"payload",
        )
        .expect("seal data frame");

        let by_id: BTreeMap<FrameId, &Frame> = [&root, &orphan, &child_of_orphan, &skipped, &data]
            .into_iter()
            .map(|f| (f.id(), f))
            .collect();
        let dag = build_dag(&by_id);

        assert_eq!(dag.nodes.len(), 1);
        assert_eq!(dag.nodes[0].frame.id(), root.id());
        assert_eq!(
            dag.unplaced,
            BTreeSet::from([orphan.id(), child_of_orphan.id(), skipped.id(), data.id()])
        );
    }
}
