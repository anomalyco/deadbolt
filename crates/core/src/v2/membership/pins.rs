//! Fixed-point member-frame pinning for `deadbolt_core::v2` membership resolution.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::{DeviceId, VaultId};

use super::super::crypto::FrameId;
use super::super::dag::DagNode;
use super::super::frame::{Frame, LogKind, MemberOp};
use super::{
    ForkMap, MemberPins, RecoveryLineage, adds_device, authorize, choose_removals, is_genesis,
    recovery_lineage, remove_target,
};

type PinChain = Vec<(u64, FrameId)>;
type RemoveRank = (u8, u64, FrameId, u64, FrameId);

pub(super) fn effective_fork_seq(raw_seqs: &BTreeSet<u64>, max_pin: Option<u64>) -> Option<u64> {
    let min_raw = *raw_seqs.first()?;
    match max_pin {
        Some(pin) if min_raw <= pin => pin.checked_add(1),
        _ => Some(min_raw),
    }
}

fn effective_forks_from(raw_member_forks: &ForkMap, pins: &MemberPins) -> BTreeMap<DeviceId, u64> {
    raw_member_forks
        .iter()
        .filter_map(|(&author, seqs)| {
            let max_pin = pins
                .get(&author)
                .and_then(|chain| chain.keys().next_back().copied());
            effective_fork_seq(seqs, max_pin).map(|s| (author, s))
        })
        .collect()
}

fn is_member_void(
    author: &DeviceId,
    seq: u64,
    id: FrameId,
    pins: &MemberPins,
    effective: &BTreeMap<DeviceId, u64>,
) -> bool {
    if let Some(pinned) = pins.get(author).and_then(|chain| chain.get(&seq)) {
        return id != *pinned;
    }
    effective
        .get(author)
        .is_some_and(|&fork_seq| seq >= fork_seq)
}

pub(super) fn apply_voids(
    nodes: &mut [DagNode<'_>],
    pins: &MemberPins,
    raw_member_forks: &ForkMap,
) -> BTreeMap<DeviceId, u64> {
    let effective = effective_forks_from(raw_member_forks, pins);
    for node in nodes {
        let h = node.frame.header();
        node.void = is_member_void(&h.author, h.seq, node.frame.id(), pins, &effective);
    }
    effective
}

/// Walks a contiguous, author-matched `LogKind::Data` `prev`-chain backward from
/// `(pin_seq, pin_id)` to `anchor` (if given) or `(0, FrameId::ZERO)`. Returns `true` iff
/// the full chain exists; exits on the first missing or mismatched frame without looping
/// past `pin_seq`. When `out` is `Some`, appends every visited frame ID.
pub(crate) fn walk_data_chain<'a>(
    author: &DeviceId,
    pin_seq: u64,
    pin_id: FrameId,
    anchor: Option<(u64, FrameId)>,
    lookup: impl Fn(&FrameId) -> Option<&'a Frame>,
    mut out: Option<&mut Vec<FrameId>>,
) -> bool {
    if pin_id.is_zero() {
        return false;
    }
    let mut cur_seq = pin_seq;
    let mut cur_id = pin_id;
    loop {
        if anchor == Some((cur_seq, cur_id)) {
            return true;
        }
        let Some(frame) = lookup(&cur_id) else {
            return false;
        };
        let h = frame.header();
        if h.kind.log_kind() != LogKind::Data || h.author != *author || h.seq != cur_seq {
            return false;
        }
        if let Some(buf) = out.as_deref_mut() {
            buf.push(cur_id);
        }
        if cur_seq == 0 {
            return h.prev.is_zero();
        }
        cur_id = h.prev;
        cur_seq -= 1;
    }
}

/// Walks a placed node's own contiguous `prev` chain from `0..=seq`.
fn prev_chain(
    nodes: &[DagNode<'_>],
    index_of: &BTreeMap<FrameId, usize>,
    mut idx: usize,
) -> Vec<(u64, FrameId)> {
    let mut chain = Vec::new();
    loop {
        let frame = nodes[idx].frame;
        let h = frame.header();
        chain.push((h.seq, frame.id()));
        if h.seq == 0 {
            break;
        }
        let Some(&prev_idx) = index_of.get(&h.prev) else {
            break;
        };
        idx = prev_idx;
    }
    chain.reverse();
    chain
}

fn is_pin_compatible(existing: Option<&BTreeMap<u64, FrameId>>, chain: &[(u64, FrameId)]) -> bool {
    existing.is_none_or(|m| chain.iter().all(|(s, id)| m.get(s).is_none_or(|e| e == id)))
}

fn chains_compatible(a: &[(u64, FrameId)], b: &[(u64, FrameId)]) -> bool {
    let n = a.len().min(b.len());
    a[..n] == b[..n]
}

fn apply_pin(pins: &mut MemberPins, author: DeviceId, chain: &[(u64, FrameId)]) -> bool {
    if !is_pin_compatible(pins.get(&author), chain) {
        return false;
    }
    let entry = pins.entry(author).or_default();
    let mut changed = false;
    for &(seq, id) in chain {
        if entry.insert(seq, id).is_none() {
            changed = true;
        }
    }
    changed
}

fn valid_remove_member_pin(
    nodes: &[DagNode<'_>],
    index_of: &BTreeMap<FrameId, usize>,
    r_idx: usize,
) -> Option<(DeviceId, usize)> {
    let r_frame = nodes[r_idx].frame;
    let remover = r_frame.header().author;
    let Some(MemberOp::Remove {
        device,
        pinned_member: Some((p_seq, p_id)),
        ..
    }) = r_frame.member_body().and_then(|b| b.op.as_ref())
    else {
        return None;
    };
    if remover == *device {
        return None;
    }
    let &p_idx = index_of.get(p_id)?;
    let ph = nodes[p_idx].frame.header();
    (ph.author == *device && ph.seq == *p_seq && nodes[r_idx].saw(p_idx))
        .then_some((*device, p_idx))
}

fn has_valid_rotate_recovery_pin(nodes: &[DagNode<'_>], r_idx: usize) -> Option<DeviceId> {
    let frame = nodes[r_idx].frame;
    let h = frame.header();
    let Some(MemberOp::RotateRecovery {
        new,
        pinned_prev_member: Some((p_seq, p_id)),
        ..
    }) = frame.member_body().and_then(|b| b.op.as_ref())
    else {
        return None;
    };
    (h.seq > 0 && *p_seq == h.seq - 1 && *p_id == h.prev && *new != h.author).then_some(*new)
}

pub(super) fn extract_explicit_pins(
    nodes: &[DagNode<'_>],
    index_of: &BTreeMap<FrameId, usize>,
    chosen: &[usize],
    lineage: &RecoveryLineage,
) -> MemberPins {
    let mut pins = MemberPins::new();
    for &r_idx in chosen {
        if let Some((device, p_idx)) = valid_remove_member_pin(nodes, index_of, r_idx) {
            apply_pin(&mut pins, device, &prev_chain(nodes, index_of, p_idx));
        }
    }
    for (&root, &ret_idx) in &lineage.retired {
        if has_valid_rotate_recovery_pin(nodes, ret_idx).is_some() {
            apply_pin(&mut pins, root, &prev_chain(nodes, index_of, ret_idx));
        }
    }
    pins
}

fn added_as_device_with_chain(
    nodes: &[DagNode<'_>],
    device: &DeviceId,
    r_idx: usize,
    chain_author: &DeviceId,
    chain: &[(u64, FrameId)],
) -> bool {
    (0..r_idx).any(|j| {
        if !nodes[r_idx].saw(j) || !adds_device(nodes[j].frame, device) {
            return false;
        }
        if !nodes[j].void {
            return true;
        }
        let h = nodes[j].frame.header();
        h.author == *chain_author && chain.contains(&(h.seq, nodes[j].frame.id()))
    })
}

fn expand_past_remove_pins(
    nodes: &[DagNode<'_>],
    index_of: &BTreeMap<FrameId, usize>,
    rotation_ok: &[bool],
    raw_member_forks: &ForkMap,
    pins: &MemberPins,
    r_idx: usize,
) -> Option<(MemberPins, Vec<usize>)> {
    let (victim, p_idx) = valid_remove_member_pin(nodes, index_of, r_idx)?;
    let chain = prev_chain(nodes, index_of, p_idx);
    if !is_pin_compatible(pins.get(&victim), &chain) {
        return None;
    }
    let mut trial = pins.clone();
    apply_pin(&mut trial, victim, &chain);
    let mut used = vec![r_idx];
    loop {
        let eff = effective_forks_from(raw_member_forks, &trial);
        let mut progress = false;
        for q in 0..r_idx {
            if !nodes[r_idx].saw(q) || !rotation_ok[q] || used.contains(&q) {
                continue;
            }
            let h = nodes[q].frame.header();
            if is_member_void(&h.author, h.seq, nodes[q].frame.id(), &trial, &eff) {
                continue;
            }
            if let Some((qv, qp)) = valid_remove_member_pin(nodes, index_of, q)
                && apply_pin(&mut trial, qv, &prev_chain(nodes, index_of, qp))
            {
                used.push(q);
                progress = true;
            }
        }
        if !progress {
            break;
        }
    }
    (trial != *pins).then_some((trial, used))
}

/// Computes the deterministic fixed-point set of pinned `Member` prefixes when forks exist:
/// 1. Non-circular pins: chosen non-self `Remove`s and unforked, non-competing `RotateRecovery`s.
/// 2. Circular non-self `Remove`s (whose remover was admitted through the victim's forked frame),
///    taking the highest-seniority valid candidate per round so non-circular removers win first.
/// 3. Unambiguously admittee-adopted `Add` frames of active (non-removed) authors.
pub(super) fn collect_member_pins(
    vault: &VaultId,
    nodes: &mut [DagNode<'_>],
    index_of: &BTreeMap<FrameId, usize>,
    rotation_ok: &[bool],
    raw_member_forks: &ForkMap,
) -> MemberPins {
    let mut pins = MemberPins::new();
    loop {
        apply_voids(nodes, &pins, raw_member_forks);
        let lineage = recovery_lineage(vault, nodes, rotation_ok);
        let structural = authorize(vault, nodes, &[], &lineage, rotation_ok);
        let (chosen, _) = choose_removals(vault, nodes, structural, &lineage, rotation_ok);

        let mut changed = false;
        // Phase 1a: chosen non-self `Remove`s and already-active `RotateRecovery` handoffs.
        for &r_idx in &chosen {
            if let Some((device, p_idx)) = valid_remove_member_pin(nodes, index_of, r_idx) {
                changed |= apply_pin(&mut pins, device, &prev_chain(nodes, index_of, p_idx));
            }
        }
        for (&root, &ret_idx) in &lineage.retired {
            if has_valid_rotate_recovery_pin(nodes, ret_idx).is_some() {
                changed |= apply_pin(&mut pins, root, &prev_chain(nodes, index_of, ret_idx));
            }
        }
        // Phase 1b: unforked, earliest `RotateRecovery` handoffs whose own `prev` was forked.
        for r_idx in 0..nodes.len() {
            if !rotation_ok[r_idx] {
                continue;
            }
            let Some(new_root) = has_valid_rotate_recovery_pin(nodes, r_idx) else {
                continue;
            };
            let h = nodes[r_idx].frame.header();
            let author = h.author;
            let r_seq = h.seq;
            if lineage.retired.contains_key(&author)
                || raw_member_forks
                    .get(&author)
                    .is_some_and(|seqs| seqs.contains(&r_seq))
                || lineage.contains(&new_root)
            {
                continue;
            }
            let earlier_or_competing = (0..nodes.len()).any(|other| {
                other != r_idx
                    && rotation_ok[other]
                    && nodes[other].frame.header().author == author
                    && nodes[other].frame.header().seq <= r_seq
                    && matches!(
                        nodes[other].frame.member_body().and_then(|b| b.op.as_ref()),
                        Some(MemberOp::RotateRecovery { .. })
                    )
            });
            if earlier_or_competing {
                continue;
            }
            let chain = prev_chain(nodes, index_of, r_idx);
            let root_ok = lineage
                .admitted
                .get(&author)
                .is_some_and(|&a| nodes[r_idx].saw(a))
                || (lineage.order.is_empty()
                    && index_of
                        .get(&chain[0].1)
                        .is_some_and(|&g| is_genesis(vault, nodes[g].frame)));
            if root_ok
                && !added_as_device_with_chain(nodes, &new_root, r_idx, &author, &chain)
                && apply_pin(&mut pins, author, &chain)
            {
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }

        // Phase 2: circular non-self `Remove`s (with chained past removals expanded).
        let base_void: Vec<bool> = nodes.iter().map(|n| n.void).collect();
        let mut best: Option<(RemoveRank, MemberPins)> = None;
        for r_idx in 0..nodes.len() {
            if base_void[r_idx] || !rotation_ok[r_idx] || chosen.contains(&r_idx) {
                continue;
            }
            let Some((trial, used)) = expand_past_remove_pins(
                nodes,
                index_of,
                rotation_ok,
                raw_member_forks,
                &pins,
                r_idx,
            ) else {
                continue;
            };
            apply_voids(nodes, &trial, raw_member_forks);
            let t_lineage = recovery_lineage(vault, nodes, rotation_ok);
            let t_structural = authorize(vault, nodes, &[], &t_lineage, rotation_ok);
            let remover = nodes[r_idx].frame.header().author;
            let Some(&first_idx) = t_structural
                .admissions
                .get(&remover)
                .and_then(|a| a.first())
            else {
                continue;
            };
            let rank = (
                u8::from(!t_lineage.contains(&remover)),
                nodes[first_idx].depth,
                nodes[first_idx].frame.id(),
                nodes[r_idx].depth,
                nodes[r_idx].frame.id(),
            );
            let (t_chosen, _) =
                choose_removals(vault, nodes, t_structural, &t_lineage, rotation_ok);
            if used.iter().all(|q| t_chosen.contains(q))
                && best.as_ref().is_none_or(|(best_rank, _)| rank < *best_rank)
            {
                best = Some((rank, trial));
            }
        }
        if let Some((_, best_trial)) = best {
            pins = best_trial;
            continue;
        }

        // Phase 3: unambiguously admittee-adopted `Add` frames of active (non-removed) authors.
        apply_voids(nodes, &pins, raw_member_forks);
        let chosen_victims: BTreeSet<DeviceId> = chosen
            .iter()
            .filter_map(|&r| remove_target(nodes[r].frame))
            .collect();
        let mut raw_candidates: Vec<(usize, Vec<usize>, DeviceId, PinChain)> = Vec::new();
        for a_idx in 0..nodes.len() {
            if !base_void[a_idx] {
                continue;
            }
            let a_frame = nodes[a_idx].frame;
            let adder = a_frame.header().author;
            let a_seq = a_frame.header().seq;
            let Some(MemberOp::Add {
                device: admittee, ..
            }) = a_frame.member_body().and_then(|b| b.op.as_ref())
            else {
                continue;
            };
            if *admittee == adder || lineage.contains(admittee) || chosen_victims.contains(&adder) {
                continue;
            }
            let adopters: Vec<usize> = ((a_idx + 1)..nodes.len())
                .filter(|&m_idx| {
                    !base_void[m_idx]
                        && rotation_ok[m_idx]
                        && nodes[m_idx].frame.header().author == *admittee
                        && nodes[m_idx].saw(a_idx)
                        && !(0..m_idx).any(|s_idx| {
                            s_idx != a_idx
                                && nodes[m_idx].saw(s_idx)
                                && nodes[s_idx].frame.header().author == adder
                                && nodes[s_idx].frame.header().seq == a_seq
                        })
                })
                .collect();
            if adopters.is_empty() {
                continue;
            }
            let chain = prev_chain(nodes, index_of, a_idx);
            if is_pin_compatible(pins.get(&adder), &chain) {
                raw_candidates.push((a_idx, adopters, adder, chain));
            }
        }
        let mut valid_candidates: Vec<(DeviceId, PinChain)> = Vec::new();
        for (a_idx, adopters, adder, chain) in raw_candidates {
            let mut trial = pins.clone();
            apply_pin(&mut trial, adder, &chain);
            apply_voids(nodes, &trial, raw_member_forks);
            let t_lineage = recovery_lineage(vault, nodes, rotation_ok);
            let t_structural = authorize(vault, nodes, &[], &t_lineage, rotation_ok);
            let adopter_ok = adopters.iter().any(|&m_idx| {
                let m_id = nodes[m_idx].frame.id();
                t_structural.non_removal_frames.contains(&m_id)
                    || t_structural.removals.contains(&m_idx)
            });
            let (_, t_authority) =
                choose_removals(vault, nodes, t_structural, &t_lineage, rotation_ok);
            if adopter_ok
                && t_authority
                    .non_removal_frames
                    .contains(&nodes[a_idx].frame.id())
            {
                valid_candidates.push((adder, chain));
            }
        }
        for i in 0..valid_candidates.len() {
            let (adder, chain) = &valid_candidates[i];
            let conflicts = valid_candidates
                .iter()
                .enumerate()
                .any(|(j, (a2, c2))| j != i && a2 == adder && !chains_compatible(chain, c2));
            if !conflicts {
                changed |= apply_pin(&mut pins, *adder, chain);
            }
        }
        if !changed {
            return pins;
        }
    }
}
