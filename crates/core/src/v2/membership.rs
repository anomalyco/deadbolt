//! Deadbolt v2 membership resolver with `class = 0` recovery lineage,
//! fraud-proof filtering, and the back-dating parking rule.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::{DeviceId, VaultId};

use super::crypto::{EpochId, FrameId, KemPublic, NetPublic};
mod pins;

pub(crate) use self::pins::walk_data_chain;
use self::pins::{apply_voids, collect_member_pins, effective_fork_seq, extract_explicit_pins};
use super::dag::{DagNode, build_dag, fork_descendants};
use super::frame::{Frame, LogKind, MemberOp};
pub use super::fraud::{
    FRAUD_PROOF_LEN, FraudError, FraudProof, VerifiedFraud, detect_fraud_in_frames,
};

/// Resolved v2 membership state after fraud filtering and `class = 0` recovery-lineage resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedMembership {
    /// Active ordinary device members (excludes removed devices and recovery roots).
    pub devices: BTreeSet<DeviceId>,
    /// Active recovery root, or `None` if no valid genesis exists or the recovery lineage is frozen.
    pub active_recovery: Option<DeviceId>,
    /// Ordered recovery root lineage `[R_0, R_1, ...]` from non-voided frames.
    pub recovery_lineage: Vec<DeviceId>,
    /// True iff a recovery-lineage principal forked in `Member` (or genesis forked at seq 0).
    pub recovery_frozen: bool,
    /// Removed ordinary devices and the highest data seq of theirs that still counts.
    pub removed: BTreeMap<DeviceId, Option<u64>>,
    /// Admitted ordinary devices ejected from `devices` solely by a `Data` fork and not
    /// yet cut by a chosen `MemberOp::Remove`. They are still removable so their `Member`
    /// authority can be revoked.
    pub data_fork_ejected: BTreeSet<DeviceId>,
    /// Admitted ordinary devices currently cut only by their own self-signed `MemberOp::Remove`
    /// (no non-self `Remove` of them is chosen). Any other member or the recovery root can still
    /// remove them to supersede their self-signed cutoff and pin their history.
    pub self_removed: BTreeSet<DeviceId>,
    /// Canonical X25519 KEM public keys for active devices and the active recovery root.
    pub kem_keys: BTreeMap<DeviceId, KemPublic>,
    /// Every admitted device's transport key (`D_net`), removed ones included, from its
    /// first authorized `Add`: signed by the device and by the key itself.
    pub nets: BTreeMap<DeviceId, NetPublic>,
    /// All authorized `Member` frame IDs (chosen removals + authorized non-removal ops).
    pub authorized_frames: BTreeSet<FrameId>,
    /// Structurally authorized mutual removal pairs `(a, b)` with `a < b`, for parking detection.
    pub mutual_removals: BTreeSet<(DeviceId, DeviceId)>,
    /// Effective `Member` fork seq per author after protecting pinned/adopted prefixes.
    pub member_fork_seq: BTreeMap<DeviceId, u64>,
    /// Effective `Data` fork seq per author after protecting pinned removal prefixes.
    pub data_fork_seq: BTreeMap<DeviceId, u64>,
    /// Pinned `Data` frame tips `(seq, id)` from chosen non-self `MemberOp::Remove` frames.
    /// Fraud proofs at `seq <= pin_seq` cannot clamp `removed[device]` below `pin_seq`.
    pub pinned_data: BTreeMap<DeviceId, (u64, FrameId)>,
    /// Declared `Data` frame tips `(seq, id)` from chosen self-signed `MemberOp::Remove` frames.
    /// Kept separate from `pinned_data` so a self-removal never overrides a `Data` fraud proof;
    /// its cutoff counts in `removed` only once the full `prev`-chain ending at `id` is proven.
    pub self_pinned_data: BTreeMap<DeviceId, (u64, FrameId)>,
    /// `self_removed` devices for which an authorized non-self `Remove` exists in the DAG but
    /// lost to a higher-priority removal (e.g. a senior device's own side removal).
    contested_self_removed: BTreeSet<DeviceId>,
    /// Highest pinned `Member` frame `(seq, id)` per author (from chosen non-self `Remove`s,
    /// unforked `RotateRecovery`s, and unambiguously admittee-adopted `Add`s).
    pub pinned_member: BTreeMap<DeviceId, (u64, FrameId)>,
    /// Full pinned `Member` prefix per author (`seq -> FrameId`), for exact twin filtering.
    pinned_member_chain: BTreeMap<DeviceId, BTreeMap<u64, FrameId>>,
    /// `Member` frames placed in the causal DAG (every `dep` and `prev` present, and `prev`
    /// continuing the author's own log). Builders only cite these.
    pub dag_frames: BTreeSet<FrameId>,
    /// `Member` frames held but not placed: a missing `dep` or `prev`, or a `prev` that does
    /// not continue the author's log. They count for nothing until they can be placed.
    pub unplaced_frames: BTreeSet<FrameId>,
    /// For each `Member` frame that is a voided fork frame or causally descends from one,
    /// the forked authors whose fork it descends from (and each proven fork frame, held or
    /// not, under its author). Keyed by frame because both readers ask about one frame.
    fork_descendants: BTreeMap<FrameId, BTreeSet<DeviceId>>,
}

impl ResolvedMembership {
    pub fn is_active_device(&self, device: &DeviceId) -> bool {
        self.devices.contains(device)
    }

    /// True iff `device` is an admitted ordinary member not yet cut by a chosen
    /// non-self `MemberOp::Remove` (active members, data-fork-ejected devices,
    /// and devices whose only chosen removal is self-signed).
    pub fn can_remove(&self, device: &DeviceId) -> bool {
        self.devices.contains(device)
            || self.data_fork_ejected.contains(device)
            || self.self_removed.contains(device)
    }

    /// Admitted ordinary devices not yet cut by a chosen non-self `MemberOp::Remove`:
    /// data-fork-ejected first, then self-removed, then active devices (disjoint sets).
    /// Yielding data-fork-ejected devices first lets sequential recovery
    /// `Remove` chains pass `rotation_coverage` on peers lacking the `Data`
    /// fraud proof.
    pub fn removable_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.data_fork_ejected
            .iter()
            .chain(self.self_removed.iter())
            .chain(self.devices.iter())
            .copied()
    }

    /// Confirms any unverified self-signed `Remove` cutoffs whose `pinned_data` tip
    /// chains back to a verified checkpoint frontier `anchors` (already bounded below
    /// a self-authored checkpoint's own `seq`).
    pub(crate) fn confirm_self_pins(
        &mut self,
        data: &BTreeMap<FrameId, Frame>,
        anchors: &BTreeMap<DeviceId, (u64, FrameId)>,
    ) {
        if self.self_pinned_data.is_empty() || anchors.is_empty() {
            return;
        }
        for (&author, &(pin_seq, pin_id)) in &self.self_pinned_data {
            let Some(&anchor) = anchors.get(&author) else {
                continue;
            };
            if walk_data_chain(
                &author,
                pin_seq,
                pin_id,
                Some(anchor),
                |id| data.get(id),
                None,
            ) {
                let cap = self
                    .data_fork_seq
                    .get(&author)
                    .map_or(Some(pin_seq), |&fork| {
                        fork.checked_sub(1).map(|c| c.min(pin_seq))
                    });
                self.removed.insert(author, cap);
            }
        }
    }

    /// Returns `members_now ∪ {recovery_now}` (eligible epoch wrap recipient set for E4).
    pub fn eligible_recipients(&self) -> BTreeSet<DeviceId> {
        let mut set = self.devices.clone();
        if let Some(root) = self.active_recovery {
            set.insert(root);
        }
        set
    }

    pub fn kem_of(&self, id: &DeviceId) -> Option<KemPublic> {
        self.kem_keys.get(id).copied()
    }

    /// Highest data seq of `author` that counts in a contiguous stream `0..=last`.
    pub fn counted_through(&self, author: &DeviceId, last: u64) -> Option<u64> {
        // A `Data` fork voids the fork seq and everything after it; a fork at seq 0 leaves
        // nothing that counts.
        let cap = match self.data_fork_seq.get(author) {
            Some(&fork_seq) => fork_seq.checked_sub(1)?,
            None => u64::MAX,
        };
        let base = if self.devices.contains(author) {
            last
        } else {
            self.removed.get(author).copied().flatten()?
        };
        Some(base.min(cap).min(last))
    }

    /// True iff `epoch` was minted by an authorized `Member` frame. Counted data must be sealed
    /// under one: reader duty rewraps only authorized epochs, so data under any other epoch (a
    /// `Remove` that lost its conflict, a rotation a root fork voided) could stay unreadable to a
    /// member forever.
    pub fn is_authorized_epoch(&self, epoch: &EpochId) -> bool {
        self.authorized_frames.contains(&epoch.as_frame_id())
    }

    /// True iff `frame` is a voided fork frame of a forked author, or descends
    /// from one: no honest frame may build on it.
    pub fn is_fork_void(&self, frame: &FrameId) -> bool {
        self.fork_descendants.contains_key(frame)
    }

    /// True iff `(author, seq)` is already pinned in the `Member` log to a different `FrameId`.
    pub fn is_pinned_member_conflict(&self, author: &DeviceId, seq: u64, id: &FrameId) -> bool {
        self.pinned_member_chain
            .get(author)
            .and_then(|chain| chain.get(&seq))
            .is_some_and(|pinned| pinned != id)
    }

    /// True iff a data frame by `author` at `seq` with membership view `mheads` counts.
    ///
    /// For an author that forked in `Member`, every head must be a placed frame outside its
    /// own fork's descendants: a head this peer cannot place may be a withheld fork-chain
    /// frame. A head under another author's fork does not disqualify it.
    pub fn counts_data(&self, author: &DeviceId, seq: u64, mheads: &[FrameId]) -> bool {
        if self.counted_through(author, seq) != Some(seq) {
            return false;
        }
        if self.member_fork_seq.contains_key(author) {
            return mheads.iter().all(|h| {
                self.dag_frames.contains(h)
                    && !self
                        .fork_descendants
                        .get(h)
                        .is_some_and(|forks| forks.contains(author))
            });
        }
        true
    }
}

/// Reasons a device must park and alert a human instead of auto-adopting a conflicting epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParkingReason {
    ReinstatedRemovedDevice { device: DeviceId },
    MutualRemoval { a: DeviceId, b: DeviceId },
    RecoveryLineageFrozen,
}

/// Result of the v2 parking rule check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParkingStatus {
    pub reasons: Vec<ParkingReason>,
}

impl ParkingStatus {
    pub fn should_park(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Evaluates the parking rule against devices this peer had previously accepted as removed.
pub fn check_parking(
    previously_removed: &BTreeSet<DeviceId>,
    resolved: &ResolvedMembership,
) -> ParkingStatus {
    let mut reasons = Vec::new();
    if resolved.recovery_frozen {
        reasons.push(ParkingReason::RecoveryLineageFrozen);
    }
    for &device in previously_removed {
        if resolved.is_active_device(&device) || resolved.contested_self_removed.contains(&device) {
            reasons.push(ParkingReason::ReinstatedRemovedDevice { device });
        }
    }
    for &(a, b) in &resolved.mutual_removals {
        reasons.push(ParkingReason::MutualRemoval { a, b });
    }
    ParkingStatus { reasons }
}

/// Resolves v2 membership from an unordered set of frames and keyless `FraudProof`s (invariant I4).
pub fn resolve<'a>(
    vault: &VaultId,
    frames: impl IntoIterator<Item = &'a Frame>,
    fraud_proofs: impl IntoIterator<Item = &'a FraudProof>,
) -> ResolvedMembership {
    resolve_checked(vault, frames, fraud_proofs, None, None)
}

type ForkMap = BTreeMap<DeviceId, BTreeSet<u64>>;
type OuterForks<'a> = (&'a ForkMap, &'a ForkMap);
type MemberPins = BTreeMap<DeviceId, BTreeMap<u64, FrameId>>;

// A causal sub-view reuses coverage decisions already made in topological order.
fn resolve_checked<'a>(
    vault: &VaultId,
    frames: impl IntoIterator<Item = &'a Frame>,
    fraud_proofs: impl IntoIterator<Item = &'a FraudProof>,
    outer_forks: Option<OuterForks<'_>>,
    checked: Option<&BTreeMap<FrameId, bool>>,
) -> ResolvedMembership {
    let all_frames: Vec<&'a Frame> = frames
        .into_iter()
        .filter(|f| f.header().vault == *vault)
        .collect();

    let mut raw_member_forks: ForkMap = outer_forks
        .map(|(member, _)| member.clone())
        .unwrap_or_default();
    let mut raw_data_forks: ForkMap = outer_forks
        .map(|(_, data)| data.clone())
        .unwrap_or_default();
    // Every proven `Member` fork frame is void unless it is the exact pinned frame at its slot.
    let mut proven_member_forks: Vec<(DeviceId, u64, FrameId)> = Vec::new();

    // A `FraudProof` was strictly verified when it was built or decoded: read that result
    // instead of verifying both signatures again on every resolve.
    let implicit_proofs = detect_fraud_in_frames(all_frames.iter().copied());
    for verified in fraud_proofs
        .into_iter()
        .map(FraudProof::verified)
        .filter(|verified| verified.vault == *vault)
        .chain(implicit_proofs.iter().map(FraudProof::verified))
    {
        match verified.log {
            LogKind::Member => {
                raw_member_forks
                    .entry(verified.author)
                    .or_default()
                    .insert(verified.seq);
                proven_member_forks.extend(
                    [verified.id_a, verified.id_b].map(|id| (verified.author, verified.seq, id)),
                );
            }
            LogKind::Data => {
                raw_data_forks
                    .entry(verified.author)
                    .or_default()
                    .insert(verified.seq);
            }
        }
    }

    let mut by_id: BTreeMap<FrameId, &'a Frame> = BTreeMap::new();
    let mut data_by_id: BTreeMap<FrameId, &'a Frame> = BTreeMap::new();
    for frame in all_frames {
        match frame.header().kind.log_kind() {
            LogKind::Member => {
                by_id.insert(frame.id(), frame);
            }
            LogKind::Data => {
                data_by_id.insert(frame.id(), frame);
            }
        }
    }

    let dag = build_dag(&by_id);
    let mut nodes = dag.nodes;
    let index_of = dag.index_of;
    let dag_frames: BTreeSet<FrameId> = nodes.iter().map(|n| n.frame.id()).collect();

    let rotation_ok = match checked {
        Some(checked) => nodes.iter().map(|n| checked[&n.frame.id()]).collect(),
        None => rotation_coverage(vault, &nodes, &raw_member_forks, &raw_data_forks),
    };

    let (pins, member_fork_seq, lineage, mutual_removals, chosen, authority) =
        if raw_member_forks.is_empty() {
            let lineage = recovery_lineage(vault, &nodes, &rotation_ok);
            let structural = authorize(vault, &nodes, &[], &lineage, &rotation_ok);
            let mutual_removals = find_mutual_removals(&nodes, &structural, &lineage);
            let (chosen, authority) =
                choose_removals(vault, &nodes, structural, &lineage, &rotation_ok);
            let pins = extract_explicit_pins(&nodes, &index_of, &chosen, &lineage);
            (
                pins,
                BTreeMap::new(),
                lineage,
                mutual_removals,
                chosen,
                authority,
            )
        } else {
            let pins = collect_member_pins(
                vault,
                &mut nodes,
                &index_of,
                &rotation_ok,
                &raw_member_forks,
            );
            let member_fork_seq = apply_voids(&mut nodes, &pins, &raw_member_forks);
            let lineage = recovery_lineage(vault, &nodes, &rotation_ok);
            let structural = authorize(vault, &nodes, &[], &lineage, &rotation_ok);
            let mutual_removals = find_mutual_removals(&nodes, &structural, &lineage);
            let (chosen, authority) =
                choose_removals(vault, &nodes, structural, &lineage, &rotation_ok);
            (
                pins,
                member_fork_seq,
                lineage,
                mutual_removals,
                chosen,
                authority,
            )
        };

    let mut fork_descendants = fork_descendants(&nodes);
    for (author, seq, id) in proven_member_forks {
        if pins.get(&author).and_then(|chain| chain.get(&seq)) != Some(&id) {
            fork_descendants.entry(id).or_default().insert(author);
        }
    }

    let mut devices: BTreeSet<DeviceId> = authority
        .admissions
        .keys()
        .copied()
        .filter(|id| !lineage.contains(id))
        .collect();
    let mut removed: BTreeMap<DeviceId, Option<u64>> = BTreeMap::new();
    let mut self_removed: BTreeSet<DeviceId> = BTreeSet::new();
    let mut pinned_data: BTreeMap<DeviceId, (u64, FrameId)> = BTreeMap::new();
    let mut self_pinned_data: BTreeMap<DeviceId, (u64, FrameId)> = BTreeMap::new();
    let mut chosen_ids: BTreeSet<FrameId> = BTreeSet::new();
    for &idx in &chosen {
        let frame = nodes[idx].frame;
        let remover = frame.header().author;
        chosen_ids.insert(frame.id());
        if let Some(MemberOp::Remove {
            device,
            last_seen_seq,
            pinned_data: pin,
            ..
        }) = frame.member_body().and_then(|b| b.op.as_ref())
        {
            devices.remove(device);
            if remover == *device {
                // A self-signed removal's cutoff is untrusted unless bound to a `FrameId`
                // whose full contiguous `Data` chain ending at `(seq, id)` is present.
                // It never enters `pinned_data`, so it cannot override a `Data` fraud proof.
                // A non-self and self removal of the same device are mutually exclusive in
                // `chosen` (and non-self sorts first); guard here too so self never raises it.
                if removed.contains_key(device) && !self_removed.contains(device) {
                    continue;
                }
                self_removed.insert(*device);
                let proven = if let (Some(seq), Some(id)) = (*last_seen_seq, *pin) {
                    self_pinned_data.insert(*device, (seq, id));
                    walk_data_chain(
                        device,
                        seq,
                        id,
                        None,
                        |fid| data_by_id.get(fid).copied(),
                        None,
                    )
                    .then_some(seq)
                } else {
                    None
                };
                removed.insert(*device, proven);
                continue;
            }
            self_removed.remove(device);
            self_pinned_data.remove(device);
            let cutoff = removed.entry(*device).or_default();
            *cutoff = (*cutoff).max(*last_seen_seq);
            // `chosen` is in canonical seniority order; a higher seq wins, ties keep senior.
            if let (Some(seq), Some(id)) = (*last_seen_seq, *pin)
                && pinned_data.get(device).is_none_or(|&(cur, _)| seq > cur)
            {
                pinned_data.insert(*device, (seq, id));
            }
        }
    }
    let contested_self_removed: BTreeSet<DeviceId> = authority
        .removals
        .iter()
        .filter_map(|&idx| {
            let victim = remove_target(nodes[idx].frame)?;
            let remover = nodes[idx].frame.header().author;
            (remover != victim && self_removed.contains(&victim)).then_some(victim)
        })
        .collect();

    let data_fork_seq: BTreeMap<DeviceId, u64> = raw_data_forks
        .iter()
        .filter_map(|(&author, seqs)| {
            let pin_seq = pinned_data.get(&author).map(|&(s, _)| s);
            effective_fork_seq(seqs, pin_seq).map(|s| (author, s))
        })
        .collect();

    let genesis_creator_forked = nodes.iter().any(|n| {
        n.frame.header().seq == 0
            && matches!(
                n.frame.member_body().and_then(|b| b.op.as_ref()),
                Some(MemberOp::Create { .. })
            )
            && member_fork_seq.get(&n.frame.header().author) == Some(&0)
    });
    // A retired root's handoff is a non-void frame, and its `pinned_prev_member` lifts any
    // retroactive fork at `seq < retire_seq` past `retire_seq`. Only the active root forking,
    // or an unpinned fork at or before a retired root's handoff, freezes recovery.
    let retired_root_forked = lineage.retired.iter().any(|(root, &ret_idx)| {
        let retire_seq = nodes[ret_idx].frame.header().seq;
        member_fork_seq.get(root).is_some_and(|&s| s <= retire_seq)
    });
    let active_root_forked = lineage
        .order
        .last()
        .is_some_and(|root| member_fork_seq.contains_key(root) || data_fork_seq.contains_key(root));
    let recovery_frozen = genesis_creator_forked || retired_root_forked || active_root_forked;
    let active_recovery = if recovery_frozen {
        None
    } else {
        lineage.order.last().copied()
    };

    let mut data_fork_ejected: BTreeSet<DeviceId> = BTreeSet::new();
    for (&author, &fork_seq) in &data_fork_seq {
        if lineage.contains(&author) {
            continue;
        }
        let was_active = devices.remove(&author);
        if was_active {
            data_fork_ejected.insert(author);
        }
        if was_active || removed.contains_key(&author) {
            let fork_cap = fork_seq.checked_sub(1);
            removed
                .entry(author)
                .and_modify(|existing| {
                    *existing = match (*existing, fork_cap) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        _ => None,
                    };
                })
                .or_insert(fork_cap);
        }
    }

    let mut authorized_frames = authority.non_removal_frames;
    authorized_frames.extend(chosen_ids);

    let still_removable = |id: &DeviceId| {
        devices.contains(id) || data_fork_ejected.contains(id) || self_removed.contains(id)
    };
    let mutual_removals: BTreeSet<(DeviceId, DeviceId)> = mutual_removals
        .into_iter()
        .filter(|(pair, between)| {
            !settled_by_root(
                &nodes,
                &lineage,
                &authorized_frames,
                still_removable,
                *pair,
                between,
            )
        })
        .map(|(pair, _)| pair)
        .collect();

    let mut kem_keys = BTreeMap::new();
    for &dev in &devices {
        if let Some(&kem) = authority.kem_keys.get(&dev) {
            kem_keys.insert(dev, kem);
        }
    }
    if let Some(root) = active_recovery
        && let Some(&kem) = authority.kem_keys.get(&root)
    {
        kem_keys.insert(root, kem);
    }

    let pinned_member = pins
        .iter()
        .filter_map(|(&author, chain)| chain.iter().next_back().map(|(&s, &id)| (author, (s, id))))
        .collect();

    ResolvedMembership {
        devices,
        active_recovery,
        recovery_lineage: lineage.order,
        recovery_frozen,
        removed,
        data_fork_ejected,
        self_removed,
        kem_keys,
        nets: authority.nets,
        authorized_frames,
        mutual_removals,
        member_fork_seq,
        data_fork_seq,
        pinned_data,
        self_pinned_data,
        contested_self_removed,
        pinned_member,
        pinned_member_chain: pins,
        dag_frames,
        unplaced_frames: dag.unplaced,
        fork_descendants,
    }
}

#[derive(Default)]
struct Authority {
    admissions: BTreeMap<DeviceId, Vec<usize>>,
    kem_keys: BTreeMap<DeviceId, KemPublic>,
    nets: BTreeMap<DeviceId, NetPublic>,
    removals: BTreeSet<usize>,
    non_removal_frames: BTreeSet<FrameId>,
}

impl Authority {
    fn admitted_before(&self, device: &DeviceId, node_idx: usize, nodes: &[DagNode<'_>]) -> bool {
        self.admissions
            .get(device)
            .is_some_and(|adds| adds.iter().any(|&add_idx| nodes[node_idx].saw(add_idx)))
    }
}

/// Coverage depends on the membership the author saw, never on removals chosen
/// in the outer view. In particular, later equivocation cannot undo a removal
/// that another author relied on when choosing its recipients.
fn rotation_coverage(
    vault: &VaultId,
    nodes: &[DagNode<'_>],
    member_forks: &ForkMap,
    data_forks: &ForkMap,
) -> Vec<bool> {
    let mut checked = BTreeMap::new();
    let mut ok = Vec::with_capacity(nodes.len());
    for (idx, node) in nodes.iter().enumerate() {
        let Some(body) = node.frame.member_body() else {
            ok.push(false);
            checked.insert(node.frame.id(), false);
            continue;
        };
        let valid = match &body.rotate {
            None => true,
            Some(rot) => {
                let new_covered = match &body.op {
                    Some(MemberOp::Create { .. }) => is_genesis(vault, node.frame),
                    Some(MemberOp::RotateRecovery { new, .. }) => {
                        rot.wraps.iter().any(|(id, _)| id == new)
                    }
                    _ => true,
                };
                // A rotation that leaves out its new recovery key (or the genesis
                // author, on `Create`) is invalid whatever the past says, and asking
                // why would allocate six sets over every frame it saw. Refuse it here.
                if !new_covered {
                    false
                } else {
                    let author = node.frame.header().author;
                    let leaving = match &body.op {
                        Some(MemberOp::Remove { device, .. }) => Some(*device),
                        Some(MemberOp::RotateRecovery { .. }) => Some(author),
                        _ => None,
                    };
                    let covered = |device: &DeviceId| {
                        Some(*device) == leaving || rot.wraps.iter().any(|(id, _)| id == device)
                    };
                    let op = |j: usize| nodes[j].frame.member_body().and_then(|b| b.op.as_ref());
                    let author = |j: usize| nodes[j].frame.header().author;
                    // One allocation-free pass over the past this node saw settles the
                    // common cases: every root and admission wrapped (the usual complete
                    // wrap), a root left unwrapped, or an unwrapped admission that no
                    // `Remove` in that past could explain.
                    let (mut roots_ok, mut uncovered_add, mut saw_remove) = (true, false, false);
                    for j in (0..idx).filter(|&j| ok[j] && node.saw(j)) {
                        match op(j) {
                            Some(MemberOp::Create { .. }) => roots_ok &= covered(&author(j)),
                            Some(MemberOp::RotateRecovery { new, .. }) => roots_ok &= covered(new),
                            Some(MemberOp::Add { device, .. }) => uncovered_add |= !covered(device),
                            Some(MemberOp::Remove { .. }) => saw_remove = true,
                            Some(MemberOp::Rewrap(_)) | None => {}
                        }
                    }
                    let covers_all_admissions = if !roots_ok {
                        // A root the rotation leaves out stays unwrapped in every later
                        // resolution, so nothing below can turn this into coverage.
                        false
                    } else if !uncovered_add {
                        // Every root and admission wrapped: the complete-wrap fast path.
                        true
                    } else if !saw_remove || !member_forks.is_empty() {
                        // No `Remove` here can have taken the unwrapped device out, or forks exist
                        // and need pin-aware resolution over `past`.
                        false
                    } else {
                        // The past frames this node saw whose own rotation check passed.
                        let past: Vec<usize> = (0..idx).filter(|&j| ok[j] && node.saw(j)).collect();
                        // A superset of past recipients makes the usual complete-wrap case cheap.
                        //
                        // A device a later `Remove` definitively took out needs no wrap any
                        // more: without that, every rotation after the first removal would fall
                        // back to resolving the whole past (the removal's recipients are not
                        // wrapped, so the superset test can never pass again). The fast path may
                        // only say so where every resolution of `past` agrees, so it walks the one
                        // admission chain a resolution is forced to take: the unique unvoided
                        // genesis, then each `Add` whose author that chain admitted and that no
                        // `Remove`, handoff (retirement) or `Member` fork can cut.
                        // A conservative recovery lineage: the genesis author and every handoff
                        // recipient. Those are admitted by `Create` or `RotateRecovery` alone, so
                        // an `Add` never explains them.
                        let lineage: BTreeSet<DeviceId> = past
                            .iter()
                            .filter(|&&j| !nodes[j].void)
                            .filter_map(|&j| match op(j) {
                                Some(MemberOp::Create { .. })
                                    if is_genesis(vault, nodes[j].frame) =>
                                {
                                    Some(author(j))
                                }
                                Some(MemberOp::RotateRecovery { new, .. }) => Some(*new),
                                _ => None,
                            })
                            .collect();
                        // Everything that can cut an author's frames: a `Remove` of it, a handoff
                        // retiring it, or a `Member` fork.
                        let targeted: BTreeSet<DeviceId> = past
                            .iter()
                            .filter_map(|&j| match op(j) {
                                Some(MemberOp::Remove { device, .. }) => Some(*device),
                                _ => None,
                            })
                            .collect();
                        let retired: BTreeSet<DeviceId> = past
                            .iter()
                            .filter_map(|&j| match op(j) {
                                Some(MemberOp::RotateRecovery { .. }) => Some(author(j)),
                                _ => None,
                            })
                            .collect();
                        let mut clean_admit: BTreeMap<DeviceId, usize> = BTreeMap::new();
                        if let Some(g) = past.iter().copied().find(|&g| {
                            !nodes[g].void
                                && is_genesis(vault, nodes[g].frame)
                                && !member_forks.contains_key(&author(g))
                        }) {
                            clean_admit.insert(author(g), g);
                        }
                        for &j in &past {
                            let Some(MemberOp::Add { device, .. }) = op(j) else {
                                continue;
                            };
                            let Some(&a_idx) = clean_admit.get(&author(j)) else {
                                continue;
                            };
                            if nodes[j].void
                                || member_forks.contains_key(&author(j))
                                || targeted.contains(&author(j))
                                || retired.contains(&author(j))
                                || lineage.contains(device)
                                || (j != a_idx && !nodes[j].saw(a_idx))
                            {
                                continue;
                            }
                            clean_admit.entry(*device).or_insert(j);
                        }
                        let mut adds: BTreeMap<DeviceId, usize> = BTreeMap::new();
                        let mut add_count: BTreeMap<DeviceId, usize> = BTreeMap::new();
                        let mut removes: BTreeMap<DeviceId, usize> = BTreeMap::new();
                        let mut remove_count: BTreeMap<DeviceId, usize> = BTreeMap::new();
                        for &j in &past {
                            match op(j) {
                                Some(MemberOp::Add { device, .. }) => {
                                    *add_count.entry(*device).or_default() += 1;
                                    adds.entry(*device).or_insert(j);
                                }
                                Some(MemberOp::Remove { device, .. }) => {
                                    *remove_count.entry(*device).or_default() += 1;
                                    removes.entry(*device).or_insert(j);
                                }
                                _ => {}
                            }
                        }
                        // The one removal shape every resolution of `past` agrees takes `device`
                        // out for good: exactly one `Add` and one `Remove` of it, a remover on the
                        // clean chain that saw that `Add`, and a removal that cuts none of the
                        // device's own frames (`choose_removals`'s `cuts_nothing`).
                        let removed = |device: &DeviceId| {
                            if lineage.contains(device)
                                || add_count.get(device) != Some(&1)
                                || remove_count.get(device) != Some(&1)
                            {
                                return false;
                            }
                            let (Some(&dev_admit), Some(&r)) =
                                (adds.get(device), removes.get(device))
                            else {
                                return false;
                            };
                            if nodes[r].void {
                                return false;
                            }
                            let remover = author(r);
                            let Some(&rem_admit) = clean_admit.get(&remover) else {
                                return false;
                            };
                            clean_admit.get(device) == Some(&dev_admit)
                                && nodes[r].saw(dev_admit)
                                && !targeted.contains(&remover)
                                && !retired.contains(&remover)
                                && !member_forks.contains_key(&remover)
                                && (r == rem_admit || nodes[r].saw(rem_admit))
                                && past.iter().all(|&i| {
                                    nodes[i].void
                                        || author(i) != *device
                                        || i == r
                                        || nodes[r].saw(i)
                                })
                        };
                        // The cheap test first: a wrapped admission never needs the
                        // removal sets.
                        past.iter().all(|&j| match op(j) {
                            Some(MemberOp::Create { .. }) => covered(&author(j)),
                            Some(MemberOp::Add { device, .. }) => {
                                covered(device) || removed(device)
                            }
                            Some(MemberOp::RotateRecovery { new, .. }) => covered(new),
                            _ => true,
                        })
                    };
                    covers_all_admissions || {
                        // Keep rejected ancestors as chain links, but deny them authority.
                        // Neither a past removal nor a fork-voided admission requires a wrap.
                        let past: Vec<_> = (0..idx)
                            .filter(|&j| node.saw(j))
                            .map(|j| nodes[j].frame)
                            .collect();
                        let unforked =
                            resolve_checked(vault, past.iter().copied(), [], None, Some(&checked))
                                .eligible_recipients();
                        let with_forks =
                            (!member_forks.is_empty() || !data_forks.is_empty()).then(|| {
                                resolve_checked(
                                    vault,
                                    past.iter().copied(),
                                    [],
                                    Some((member_forks, data_forks)),
                                    Some(&checked),
                                )
                                .eligible_recipients()
                            });
                        unforked
                            .iter()
                            .filter(|id| with_forks.as_ref().is_none_or(|f| f.contains(id)))
                            .all(covered)
                    }
                }
            }
        };
        ok.push(valid);
        checked.insert(node.frame.id(), valid);
    }
    ok
}

/// The `class = 0` recovery lineage of one resolve: derived once by [`recovery_lineage`],
/// then only read. Removals never touch it (a root is no `Remove`'s victim), so it is the
/// same under every set of chosen removals.
#[derive(Default)]
struct RecoveryLineage {
    /// Roots in handoff order `[R_0, R_1, ...]`.
    order: Vec<DeviceId>,
    /// The node that admitted each root: genesis for `R_0`, else the handoff naming it.
    admitted: BTreeMap<DeviceId, usize>,
    /// The handoff node that retired each root but the last.
    retired: BTreeMap<DeviceId, usize>,
}

impl RecoveryLineage {
    fn contains(&self, device: &DeviceId) -> bool {
        self.admitted.contains_key(device)
    }

    /// True iff `author` is a root that handed off before node `idx`. Nodes are in causal
    /// order, so that handoff never saw `idx`: a retired root authorizes nothing more.
    fn retired_before(&self, author: &DeviceId, idx: usize) -> bool {
        self.retired.get(author).is_some_and(|&ret| ret < idx)
    }

    /// True iff node `idx` is the handoff that retired `author`.
    fn handed_off_at(&self, author: &DeviceId, idx: usize) -> bool {
        self.retired.get(author) == Some(&idx)
    }
}

/// The one place the handoff rule lives: a non-void, covered `RotateRecovery` by the live
/// root, which saw its own admission, to a key that is neither a root already nor was ever
/// added as an ordinary device.
fn recovery_lineage(
    vault: &VaultId,
    nodes: &[DagNode<'_>],
    rotation_ok: &[bool],
) -> RecoveryLineage {
    let mut lineage = RecoveryLineage::default();
    let Some(genesis_idx) = nodes
        .iter()
        .position(|n| !n.void && is_genesis(vault, n.frame))
    else {
        return lineage;
    };
    let genesis_author = nodes[genesis_idx].frame.header().author;
    lineage.order.push(genesis_author);
    lineage.admitted.insert(genesis_author, genesis_idx);
    for (idx, node) in nodes.iter().enumerate() {
        if idx == genesis_idx || node.void || !rotation_ok[idx] {
            continue;
        }
        let author = node.frame.header().author;
        let Some(&admit_idx) = lineage.admitted.get(&author) else {
            continue;
        };
        if !node.saw(admit_idx) || lineage.retired.contains_key(&author) {
            continue;
        }
        if let Some(MemberOp::RotateRecovery { new, .. }) =
            node.frame.member_body().and_then(|b| b.op.as_ref())
            && !lineage.contains(new)
            && !added_as_device(nodes, new, idx)
        {
            lineage.order.push(*new);
            lineage.admitted.insert(*new, idx);
            lineage.retired.insert(author, idx);
        }
    }
    lineage
}

fn authorize(
    vault: &VaultId,
    nodes: &[DagNode<'_>],
    chosen: &[usize],
    lineage: &RecoveryLineage,
    rotation_ok: &[bool],
) -> Authority {
    let mut state = Authority::default();
    let mut cuts: BTreeMap<DeviceId, Vec<usize>> = BTreeMap::new();
    for &r_idx in chosen {
        if let Some(victim) = remove_target(nodes[r_idx].frame) {
            debug_assert!(!lineage.contains(&victim), "a root is never removed");
            cuts.entry(victim).or_default().push(r_idx);
        }
    }
    let Some(genesis_idx) = nodes
        .iter()
        .position(|n| !n.void && is_genesis(vault, n.frame))
    else {
        return state;
    };
    let genesis = nodes[genesis_idx].frame;
    let genesis_author = genesis.header().author;
    let Some(MemberOp::Create { recovery_kem, .. }) =
        genesis.member_body().and_then(|b| b.op.as_ref())
    else {
        return state;
    };
    state.admissions.insert(genesis_author, vec![genesis_idx]);
    state.kem_keys.insert(genesis_author, *recovery_kem);
    state.non_removal_frames.insert(genesis.id());

    for (idx, node) in nodes.iter().enumerate() {
        if idx == genesis_idx || node.void || !rotation_ok[idx] {
            continue;
        }
        let author = node.frame.header().author;
        let Some(body) = node.frame.member_body() else {
            continue;
        };
        let cut = cuts.get(&author).is_some_and(|removals| {
            removals
                .iter()
                .any(|&r_idx| r_idx != idx && !nodes[r_idx].saw(idx))
        });
        if cut {
            continue;
        }
        if lineage.retired_before(&author, idx) || !state.admitted_before(&author, idx, nodes) {
            continue;
        }
        match &body.op {
            Some(MemberOp::Create { .. }) => {}
            Some(MemberOp::Add {
                device,
                kem,
                consent,
                ..
            }) => {
                // Re-adding a device whose removal this frame saw would hand the removed key
                // the post-removal epoch through the inline `Rewrap`.
                let readd = cuts
                    .get(device)
                    .is_some_and(|removals| removals.iter().any(|&r_idx| node.saw(r_idx)));
                if !lineage.contains(device) && !readd {
                    state.admissions.entry(*device).or_default().push(idx);
                    state.kem_keys.entry(*device).or_insert(*kem);
                    state.nets.entry(*device).or_insert(consent.net);
                    state.non_removal_frames.insert(node.frame.id());
                }
            }
            Some(MemberOp::Remove { device, .. }) => {
                if !lineage.contains(device) && state.admitted_before(device, idx, nodes) {
                    state.removals.insert(idx);
                }
            }
            Some(MemberOp::RotateRecovery { new, new_kem, .. }) => {
                if lineage.handed_off_at(&author, idx) {
                    state.admissions.entry(*new).or_default().push(idx);
                    state.kem_keys.insert(*new, *new_kem);
                    state.non_removal_frames.insert(node.frame.id());
                }
            }
            Some(MemberOp::Rewrap(_)) | None => {
                state.non_removal_frames.insert(node.frame.id());
            }
        }
    }
    state
}

fn choose_removals(
    vault: &VaultId,
    nodes: &[DagNode<'_>],
    structural: Authority,
    lineage: &RecoveryLineage,
    rotation_ok: &[bool],
) -> (Vec<usize>, Authority) {
    let mut candidates: Vec<usize> = structural.removals.iter().copied().collect();
    candidates.sort_by_key(|&idx| {
        let author = nodes[idx].frame.header().author;
        // 0: recovery root, 1: non-self member, 2: self-removal. A self-signed removal
        // never outranks another device's removal, so a stolen senior device cannot drop
        // its own revocation or keep an inflated cutoff.
        let class = if lineage.contains(&author) {
            0u8
        } else if remove_target(nodes[idx].frame) == Some(author) {
            2u8
        } else {
            1u8
        };
        let first_idx = structural.admissions[&author][0];
        (
            class,
            nodes[first_idx].depth,
            nodes[first_idx].frame.id(),
            nodes[idx].depth,
            nodes[idx].frame.id(),
        )
    });
    let mut chosen: Vec<usize> = Vec::new();
    let mut current = structural;
    for candidate in candidates {
        let Some(victim) = remove_target(nodes[candidate].frame) else {
            continue;
        };
        if chosen.iter().any(|&winner| {
            remove_target(nodes[winner].frame) == Some(victim) && nodes[candidate].saw(winner)
        }) {
            continue;
        }
        let cuts_nothing = nodes.iter().enumerate().all(|(i, n)| {
            n.void
                || ((n.frame.header().author != victim
                    || i == candidate
                    || nodes[candidate].saw(i))
                    && !(n.saw(candidate) && adds_device(n.frame, &victim)))
        });
        if cuts_nothing {
            if current.removals.contains(&candidate)
                && !chosen.iter().any(|&winner| {
                    remove_target(nodes[winner].frame) == Some(victim)
                        && nodes[winner].saw(candidate)
                })
            {
                chosen.push(candidate);
            }
            continue;
        }
        chosen.push(candidate);
        let trial = authorize(vault, nodes, &chosen, lineage, rotation_ok);
        let valid = chosen.iter().all(|&winner| {
            let Some(w_victim) = remove_target(nodes[winner].frame) else {
                return false;
            };
            trial.removals.contains(&winner)
                && !chosen.iter().any(|&other| {
                    other != winner
                        && remove_target(nodes[other].frame) == Some(w_victim)
                        && nodes[winner].saw(other)
                })
        });
        if valid {
            current = trial;
        } else {
            chosen.pop();
        }
    }
    (chosen, current)
}

/// Pairs of devices that removed each other, each with the removals between
/// them, unless a recovery-lineage (`class = 0`) removal of either one, made
/// after seeing every removal between them, has settled it.
fn find_mutual_removals(
    nodes: &[DagNode<'_>],
    structural: &Authority,
    lineage: &RecoveryLineage,
) -> BTreeMap<(DeviceId, DeviceId), Vec<usize>> {
    let mut edges: BTreeMap<(DeviceId, DeviceId), Vec<usize>> = BTreeMap::new();
    let mut by_root: Vec<(usize, DeviceId)> = Vec::new();
    for &idx in &structural.removals {
        if let Some(victim) = remove_target(nodes[idx].frame) {
            let author = nodes[idx].frame.header().author;
            edges.entry((author, victim)).or_default().push(idx);
            if lineage.contains(&author) {
                by_root.push((idx, victim));
            }
        }
    }
    edges
        .keys()
        .copied()
        .filter(|&(a, b)| a < b && edges.contains_key(&(b, a)))
        .map(|(a, b)| {
            let between: Vec<usize> = edges[&(a, b)]
                .iter()
                .chain(&edges[&(b, a)])
                .copied()
                .collect();
            ((a, b), between)
        })
        .filter(|((a, b), between)| {
            !by_root.iter().any(|&(r, victim)| {
                (victim == *a || victim == *b) && between.iter().all(|&j| nodes[r].saw(j))
            })
        })
        .collect()
}

/// Whether the recovery root has acted since a mutual removal (a counted
/// `Add` or `Remove` by a lineage root that saw every removal `between`
/// the pair) and neither device of the pair is still active: no one is left
/// whose side needs a person to choose. A root's frame stays counted when it
/// hands the kit on, so a rotation never undoes the settlement.
fn settled_by_root(
    nodes: &[DagNode<'_>],
    lineage: &RecoveryLineage,
    authorized: &BTreeSet<FrameId>,
    still_removable: impl Fn(&DeviceId) -> bool,
    (a, b): (DeviceId, DeviceId),
    between: &[usize],
) -> bool {
    if still_removable(&a) || still_removable(&b) {
        return false;
    }
    nodes.iter().any(|n| {
        let author = n.frame.header().author;
        authorized.contains(&n.frame.id())
            && lineage.contains(&author)
            && matches!(
                n.frame.member_body().and_then(|b| b.op.as_ref()),
                Some(MemberOp::Add { .. } | MemberOp::Remove { .. })
            )
            && between.iter().all(|&j| n.saw(j))
    })
}

fn is_genesis(vault: &VaultId, frame: &Frame) -> bool {
    let h = frame.header();
    let Some(body) = frame.member_body() else {
        return false;
    };
    matches!(
        (&body.op, &body.rotate),
        (Some(MemberOp::Create { nonce, .. }), Some(rot))
            if h.seq == 0
                && h.prev.is_zero()
                && rot.wraps.iter().any(|(id, _)| *id == h.author)
                && body.deps.is_empty()
                && super::crypto::derive_vault_id(&h.author, nonce) == *vault
    )
}

fn adds_device(frame: &Frame, device: &DeviceId) -> bool {
    matches!(
        frame.member_body().and_then(|b| b.op.as_ref()),
        Some(MemberOp::Add { device: d, .. }) if d == device
    )
}

/// True iff some non-void `Add` of `device` as an ordinary device is in `past(idx)`: such a
/// device can never become a recovery root.
fn added_as_device(nodes: &[DagNode<'_>], device: &DeviceId, idx: usize) -> bool {
    nodes
        .iter()
        .enumerate()
        .any(|(j, n)| !n.void && nodes[idx].saw(j) && adds_device(n.frame, device))
}

fn remove_target(frame: &Frame) -> Option<DeviceId> {
    match frame.member_body().and_then(|b| b.op.as_ref()) {
        Some(MemberOp::Remove { device, .. }) => Some(*device),
        _ => None,
    }
}
