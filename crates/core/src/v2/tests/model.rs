//! Independent brute-force exponential reference model and `DEADBOLT_MEMBERSHIP_CASES`
//! property tests proving invariant I4 (order independence, `class = 0` recovery lineage,
//! `RotateRecovery`, and keyless `FraudProof` filtering).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::id::{DeviceId, DeviceSecret, VaultId};

use super::super::*;

pub(super) struct TestPool {
    pub(super) roots: Vec<RecoverySecret>,
    pub(super) root_sks: Vec<DeviceSecret>,
    pub(super) devices: Vec<DeviceKeys>,
    pub(super) nonce: [u8; 32],
    pub(super) vault: VaultId,
}

pub(super) fn pool() -> &'static TestPool {
    static POOL: OnceLock<TestPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let roots: Vec<_> = (0u8..4)
            .map(|i| RecoverySecret::from_bytes([100 + i; 32]))
            .collect();
        let root_sks: Vec<_> = roots.iter().map(RecoverySecret::signing_key).collect();
        let devices: Vec<_> = (0u8..5)
            .map(|i| DeviceKeys::from_seed(&[200 + i; 32]))
            .collect();
        let nonce = [0x77; 32];
        let vault = derive_vault_id(&roots[0].recovery_id(), &nonce);
        TestPool {
            roots,
            root_sks,
            devices,
            nonce,
            vault,
        }
    })
}

// ============================================================================
// Independent brute-force reference model (zero shared code with membership.rs)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefState {
    devices: BTreeSet<DeviceId>,
    active_recovery: Option<DeviceId>,
    recovery_frozen: bool,
    removed: BTreeMap<DeviceId, Option<u64>>,
    data_fork_ejected: BTreeSet<DeviceId>,
    self_removed: BTreeSet<DeviceId>,
    authorized_frames: BTreeSet<FrameId>,
}

type ForkMap = BTreeMap<DeviceId, BTreeSet<u64>>;
type OuterForks<'a> = (&'a ForkMap, &'a ForkMap);
type PinMap = BTreeMap<DeviceId, BTreeMap<u64, FrameId>>;
type PinChain = Vec<(u64, FrameId)>;
type RemoveRank = (u8, u64, FrameId, u64, FrameId);

fn ref_eff_fork(seqs: &BTreeSet<u64>, max_pin: Option<u64>) -> Option<u64> {
    let min_raw = *seqs.first()?;
    match max_pin {
        Some(pin) if min_raw <= pin => pin.checked_add(1),
        _ => Some(min_raw),
    }
}

fn ref_eff_map(raw: &ForkMap, pins: &PinMap) -> BTreeMap<DeviceId, u64> {
    raw.iter()
        .filter_map(|(&a, seqs)| {
            let max_pin = pins.get(&a).and_then(|m| m.keys().next_back().copied());
            ref_eff_fork(seqs, max_pin).map(|s| (a, s))
        })
        .collect()
}

fn ref_void(f: &Frame, pins: &PinMap, eff: &BTreeMap<DeviceId, u64>) -> bool {
    let h = f.header();
    if let Some(pid) = pins.get(&h.author).and_then(|m| m.get(&h.seq)) {
        return f.id() != *pid;
    }
    eff.get(&h.author).is_some_and(|&s| h.seq >= s)
}

fn ref_chain(frames: &[&Frame], mut idx: usize) -> Vec<(u64, FrameId)> {
    let mut out = Vec::new();
    loop {
        let f = frames[idx];
        out.push((f.header().seq, f.id()));
        if f.header().seq == 0 {
            break;
        }
        let Some(p) = frames.iter().position(|x| x.id() == f.header().prev) else {
            break;
        };
        idx = p;
    }
    out.reverse();
    out
}

fn ref_compat(existing: Option<&BTreeMap<u64, FrameId>>, chain: &[(u64, FrameId)]) -> bool {
    existing.is_none_or(|m| chain.iter().all(|(s, id)| m.get(s).is_none_or(|e| e == id)))
}

fn ref_apply_pin(pins: &mut PinMap, author: DeviceId, chain: &[(u64, FrameId)]) -> bool {
    if !ref_compat(pins.get(&author), chain) {
        return false;
    }
    let e = pins.entry(author).or_default();
    let mut added = false;
    for &(s, id) in chain {
        if e.insert(s, id).is_none() {
            added = true;
        }
    }
    added
}

struct RefGraph<'a> {
    vault: VaultId,
    frames: Vec<&'a Frame>,
    data_by_id: BTreeMap<FrameId, &'a Frame>,
    past: Vec<BTreeSet<usize>>,
    depth: Vec<u64>,
    void: Vec<bool>,
    rotation_ok: Vec<bool>,
    member_fork_seq: BTreeMap<DeviceId, u64>,
    raw_data_forks: ForkMap,
    genesis: Option<usize>,
    lineage: BTreeSet<DeviceId>,
    lineage_order: Vec<DeviceId>,
    retired: BTreeMap<DeviceId, usize>,
}

impl<'a> RefGraph<'a> {
    fn build(vault: VaultId, all_frames: &'a [Frame], proofs: &[FraudProof]) -> Self {
        Self::build_checked(
            vault,
            &all_frames.iter().collect::<Vec<_>>(),
            proofs,
            None,
            None,
        )
    }

    fn build_checked(
        vault: VaultId,
        all_frames: &[&'a Frame],
        proofs: &[FraudProof],
        outer_forks: Option<OuterForks<'_>>,
        checked: Option<&BTreeMap<FrameId, bool>>,
    ) -> Self {
        let mut raw_member_forks: ForkMap = outer_forks
            .map(|(member, _)| member.clone())
            .unwrap_or_default();
        let mut raw_data_forks: ForkMap = outer_forks
            .map(|(_, data)| data.clone())
            .unwrap_or_default();

        // Scan explicit proofs + all frame pairs directly (no detect_fraud_in_frames call).
        for p in proofs {
            let v = p.verified();
            if v.vault == vault {
                match v.log {
                    LogKind::Member => {
                        raw_member_forks.entry(v.author).or_default().insert(v.seq);
                    }
                    LogKind::Data => {
                        raw_data_forks.entry(v.author).or_default().insert(v.seq);
                    }
                }
            }
        }
        for i in 0..all_frames.len() {
            let hi = all_frames[i].header();
            if hi.vault != vault {
                continue;
            }
            for j in (i + 1)..all_frames.len() {
                let hj = all_frames[j].header();
                if hj.vault == vault
                    && hi.author == hj.author
                    && hi.kind.log_kind() == hj.kind.log_kind()
                    && hi.seq == hj.seq
                    && all_frames[i].id() != all_frames[j].id()
                {
                    match hi.kind.log_kind() {
                        LogKind::Member => {
                            raw_member_forks
                                .entry(hi.author)
                                .or_default()
                                .insert(hi.seq);
                        }
                        LogKind::Data => {
                            raw_data_forks.entry(hi.author).or_default().insert(hi.seq);
                        }
                    }
                }
            }
        }

        // Deduplicate Member and Data frames.
        let mut unique: BTreeMap<FrameId, &'a Frame> = BTreeMap::new();
        let mut data_by_id: BTreeMap<FrameId, &'a Frame> = BTreeMap::new();
        for f in all_frames {
            if f.header().vault != vault {
                continue;
            }
            match f.header().kind.log_kind() {
                LogKind::Member => {
                    unique.insert(f.id(), f);
                }
                LogKind::Data => {
                    data_by_id.insert(f.id(), f);
                }
            }
        }

        // Build causal graph directly by hash deps.
        let mut frames: Vec<&'a Frame> = Vec::new();
        let mut past: Vec<BTreeSet<usize>> = Vec::new();
        let mut depth: Vec<u64> = Vec::new();
        loop {
            let mut ready: Vec<&'a Frame> = unique
                .values()
                .copied()
                .filter(|f| !frames.iter().any(|x| x.id() == f.id()))
                .filter(|f| {
                    let h = f.header();
                    // Per-author continuity: seq 0, or `prev` is the same author's seq - 1,
                    // already placed (an implicit causal parent).
                    let prev_ok = h.seq == 0
                        || frames.iter().any(|x| {
                            x.id() == h.prev
                                && x.header().author == h.author
                                && x.header().seq.checked_add(1) == Some(h.seq)
                        });
                    prev_ok
                        && f.member_body().is_some_and(|b| {
                            b.deps.iter().all(|d| frames.iter().any(|x| x.id() == *d))
                        })
                })
                .collect();
            if ready.is_empty() {
                break;
            }
            ready.sort_by_key(|f| f.id());
            for f in ready {
                let body = f.member_body().unwrap();
                let mut pset = BTreeSet::new();
                let mut d = 0u64;
                let prev = (f.header().seq > 0).then_some(f.header().prev);
                for dep in body.deps.iter().chain(prev.iter()) {
                    let pidx = frames.iter().position(|x| x.id() == *dep).unwrap();
                    pset.insert(pidx);
                    pset.extend(&past[pidx]);
                    d = d.max(depth[pidx] + 1);
                }
                frames.push(f);
                past.push(pset);
                depth.push(d);
            }
        }

        let rotation_ok = if let Some(checked) = checked {
            frames.iter().map(|f| checked[&f.id()]).collect::<Vec<_>>()
        } else {
            let mut checked = BTreeMap::new();
            let mut ok = Vec::new();
            for i in 0..frames.len() {
                let frame = frames[i];
                let body = frame.member_body().unwrap();
                let valid = if let Some(rot) = &body.rotate {
                    let leaving = match body.op {
                        Some(MemberOp::Remove { device, .. }) => Some(device),
                        Some(MemberOp::RotateRecovery { .. }) => Some(frame.header().author),
                        _ => None,
                    };
                    let covers_new = match body.op {
                        Some(MemberOp::Create { nonce, .. }) => {
                            frame.header().seq == 0
                                && frame.header().prev.is_zero()
                                && body.deps.is_empty()
                                && derive_vault_id(&frame.header().author, &nonce) == vault
                                && rot.wraps.iter().any(|(id, _)| *id == frame.header().author)
                        }
                        Some(MemberOp::RotateRecovery { new, .. }) => {
                            rot.wraps.iter().any(|(id, _)| *id == new)
                        }
                        _ => true,
                    };
                    let causal: Vec<_> = past[i].iter().map(|&j| frames[j]).collect();
                    let recipients = |state: RefState| {
                        state
                            .devices
                            .into_iter()
                            .chain(state.active_recovery)
                            .collect::<BTreeSet<_>>()
                    };
                    let unforked = recipients(
                        Self::build_checked(vault, &causal, &[], None, Some(&checked)).solve(),
                    );
                    let with_forks = (!raw_member_forks.is_empty() || !raw_data_forks.is_empty())
                        .then(|| {
                            recipients(
                                Self::build_checked(
                                    vault,
                                    &causal,
                                    &[],
                                    Some((&raw_member_forks, &raw_data_forks)),
                                    Some(&checked),
                                )
                                .solve(),
                            )
                        });
                    covers_new
                        && unforked
                            .iter()
                            .filter(|id| with_forks.as_ref().is_none_or(|f| f.contains(id)))
                            .all(|id| {
                                Some(*id) == leaving
                                    || rot.wraps.iter().any(|(recipient, _)| recipient == id)
                            })
                } else {
                    true
                };
                checked.insert(frame.id(), valid);
                ok.push(valid);
            }
            ok
        };

        let mut pins = PinMap::new();
        let make = |pins: &PinMap| -> Self {
            let eff = ref_eff_map(&raw_member_forks, pins);
            let void: Vec<bool> = frames.iter().map(|f| ref_void(f, pins, &eff)).collect();
            let mut g = Self {
                vault,
                frames: frames.clone(),
                data_by_id: data_by_id.clone(),
                past: past.clone(),
                depth: depth.clone(),
                void,
                rotation_ok: rotation_ok.clone(),
                member_fork_seq: eff,
                raw_data_forks: raw_data_forks.clone(),
                genesis: None,
                lineage: BTreeSet::new(),
                lineage_order: Vec::new(),
                retired: BTreeMap::new(),
            };
            g.recompute_lineage();
            g
        };

        let mut topo: Vec<usize> = (0..frames.len()).collect();
        topo.sort_by_key(|&i| (depth[i], frames[i].id()));

        let remove_pin = |r: usize| -> Option<(DeviceId, usize)> {
            let f = frames[r];
            let Some(MemberOp::Remove {
                device,
                pinned_member: Some((pseq, pid)),
                ..
            }) = f.member_body().and_then(|b| b.op.as_ref())
            else {
                return None;
            };
            if f.header().author == *device {
                return None;
            }
            let p = frames.iter().position(|x| x.id() == *pid)?;
            (frames[p].header().author == *device
                && frames[p].header().seq == *pseq
                && past[r].contains(&p))
            .then_some((*device, p))
        };

        let rot_pin = |r: usize| -> Option<DeviceId> {
            let f = frames[r];
            let h = f.header();
            let Some(MemberOp::RotateRecovery {
                new,
                pinned_prev_member: Some((pseq, pid)),
                ..
            }) = f.member_body().and_then(|b| b.op.as_ref())
            else {
                return None;
            };
            (h.seq > 0 && *pseq == h.seq - 1 && *pid == h.prev && *new != h.author).then_some(*new)
        };

        if raw_member_forks.is_empty() {
            return make(&pins);
        }

        loop {
            let cur = make(&pins);
            let winners = cur.winners();
            let mut changed = false;
            for &r in &winners {
                if let Some((dev, p)) = remove_pin(r) {
                    changed |= ref_apply_pin(&mut pins, dev, &ref_chain(&frames, p));
                }
            }
            for (&root, &ret) in &cur.retired {
                if rot_pin(ret).is_some() {
                    changed |= ref_apply_pin(&mut pins, root, &ref_chain(&frames, ret));
                }
            }
            for &r in &topo {
                if !rotation_ok[r] {
                    continue;
                }
                let Some(new_root) = rot_pin(r) else {
                    continue;
                };
                let h = frames[r].header();
                if cur.retired.contains_key(&h.author)
                    || raw_member_forks
                        .get(&h.author)
                        .is_some_and(|s| s.contains(&h.seq))
                    || cur.lineage.contains(&new_root)
                {
                    continue;
                }
                let earlier = (0..frames.len()).any(|o| {
                    o != r
                        && rotation_ok[o]
                        && frames[o].header().author == h.author
                        && frames[o].header().seq <= h.seq
                        && matches!(
                            frames[o].member_body().and_then(|b| b.op.as_ref()),
                            Some(MemberOp::RotateRecovery { .. })
                        )
                });
                if earlier {
                    continue;
                }
                let chain = ref_chain(&frames, r);
                let g_ok = frames
                    .iter()
                    .find(|x| x.id() == chain[0].1)
                    .is_some_and(|x| Self::is_genesis_frame(vault, x));
                let root_ok = cur
                    .root_admit(&h.author)
                    .is_some_and(|a| past[r].contains(&a))
                    || (cur.lineage_order.is_empty() && g_ok);
                let added_as_dev = past[r].iter().any(|&j| {
                    let is_add = matches!(
                        frames[j].member_body().and_then(|b| b.op.as_ref()),
                        Some(MemberOp::Add { device, .. }) if *device == new_root
                    );
                    is_add
                        && (!cur.void[j]
                            || (frames[j].header().author == h.author
                                && chain.contains(&(frames[j].header().seq, frames[j].id()))))
                });
                if root_ok && !added_as_dev && ref_apply_pin(&mut pins, h.author, &chain) {
                    changed = true;
                    break;
                }
            }
            if changed {
                continue;
            }
            let mut best: Option<(RemoveRank, PinMap)> = None;
            for &r in &topo {
                if cur.void[r] || !rotation_ok[r] || winners.contains(&r) {
                    continue;
                }
                let Some((victim, p)) = remove_pin(r) else {
                    continue;
                };
                let chain = ref_chain(&frames, p);
                if !ref_compat(pins.get(&victim), &chain) {
                    continue;
                }
                let mut trial = pins.clone();
                ref_apply_pin(&mut trial, victim, &chain);
                let mut used = vec![r];
                loop {
                    let eff = ref_eff_map(&raw_member_forks, &trial);
                    let mut prog = false;
                    for &q in &topo {
                        if !past[r].contains(&q) || !rotation_ok[q] || used.contains(&q) {
                            continue;
                        }
                        if ref_void(frames[q], &trial, &eff) {
                            continue;
                        }
                        if let Some((qv, qp)) = remove_pin(q)
                            && ref_apply_pin(&mut trial, qv, &ref_chain(&frames, qp))
                        {
                            used.push(q);
                            prog = true;
                        }
                    }
                    if !prog {
                        break;
                    }
                }
                if trial == pins {
                    continue;
                }
                let tg = make(&trial);
                let Some(rank_a) = tg.seniority(frames[r].header().author) else {
                    continue;
                };
                let rank = (rank_a.0, rank_a.1, rank_a.2, depth[r], frames[r].id());
                let tw = tg.winners();
                if used.iter().all(|q| tw.contains(q))
                    && best.as_ref().is_none_or(|(br, _)| rank < *br)
                {
                    best = Some((rank, trial));
                }
            }
            if let Some((_, trial)) = best {
                pins = trial;
                continue;
            }
            let victims: BTreeSet<DeviceId> = winners.iter().map(|&r| cur.target(r)).collect();
            let mut cands: Vec<(DeviceId, PinChain)> = Vec::new();
            for &a in &topo {
                if !cur.void[a] {
                    continue;
                }
                let adder = frames[a].header().author;
                let a_seq = frames[a].header().seq;
                let Some(MemberOp::Add {
                    device: admittee, ..
                }) = frames[a].member_body().and_then(|b| b.op.as_ref())
                else {
                    continue;
                };
                if *admittee == adder || cur.lineage.contains(admittee) || victims.contains(&adder)
                {
                    continue;
                }
                let adopters: Vec<usize> = topo
                    .iter()
                    .copied()
                    .filter(|&m| {
                        !cur.void[m]
                            && rotation_ok[m]
                            && frames[m].header().author == *admittee
                            && past[m].contains(&a)
                            && !past[m].iter().any(|&s| {
                                s != a
                                    && frames[s].header().author == adder
                                    && frames[s].header().seq == a_seq
                            })
                    })
                    .collect();
                if adopters.is_empty() {
                    continue;
                }
                let chain = ref_chain(&frames, a);
                if !ref_compat(pins.get(&adder), &chain) {
                    continue;
                }
                let mut trial = pins.clone();
                ref_apply_pin(&mut trial, adder, &chain);
                let tg = make(&trial);
                let tw = tg.winners();
                if adopters.iter().any(|&m| tg.authorized(m, &[])) && tg.authorized(a, &tw) {
                    cands.push((adder, chain));
                }
            }
            for i in 0..cands.len() {
                let (adder, chain) = &cands[i];
                let conflicts = cands.iter().enumerate().any(|(j, (a2, c2))| {
                    j != i && a2 == adder && {
                        let n = chain.len().min(c2.len());
                        chain[..n] != c2[..n]
                    }
                });
                if !conflicts {
                    changed |= ref_apply_pin(&mut pins, *adder, chain);
                }
            }
            if !changed {
                return cur;
            }
        }
    }

    fn is_genesis_frame(vault: VaultId, frame: &Frame) -> bool {
        frame.header().seq == 0
            && frame.header().prev.is_zero()
            && matches!(
                frame.member_body(),
                Some(MemberBody {
                    deps,
                    op: Some(MemberOp::Create { nonce, .. }),
                    rotate: Some(rot),
                }) if rot.wraps.iter().any(|(id, _)| *id == frame.header().author)
                    && deps.is_empty()
                    && derive_vault_id(&frame.header().author, nonce) == vault
            )
    }

    fn root_admit(&self, root: &DeviceId) -> Option<usize> {
        let g = self.genesis?;
        if self.frames[g].header().author == *root {
            return Some(g);
        }
        (0..self.frames.len()).find(|&i| {
            self.retired.values().any(|&r| r == i)
                && matches!(self.op(i), Some(MemberOp::RotateRecovery { new, .. }) if new == root)
        })
    }

    fn recompute_lineage(&mut self) {
        self.genesis = (0..self.frames.len())
            .filter(|&i| !self.void[i] && Self::is_genesis_frame(self.vault, self.frames[i]))
            .min_by_key(|&i| (self.depth[i], self.frames[i].id()));
        self.lineage.clear();
        self.lineage_order.clear();
        self.retired.clear();
        let mut root_admit: BTreeMap<DeviceId, usize> = BTreeMap::new();
        if let Some(g) = self.genesis {
            let r0 = self.frames[g].header().author;
            self.lineage.insert(r0);
            self.lineage_order.push(r0);
            root_admit.insert(r0, g);
            let mut order: Vec<usize> = (0..self.frames.len()).collect();
            order.sort_by_key(|&i| (self.depth[i], self.frames[i].id()));
            for i in order {
                if i == g || self.void[i] || !self.rotation_ok[i] {
                    continue;
                }
                let author = self.frames[i].header().author;
                let Some(&admit) = root_admit.get(&author) else {
                    continue;
                };
                if !self.past[i].contains(&admit) || self.retired.contains_key(&author) {
                    continue;
                }
                let added_as_device = |dev: &DeviceId| {
                    (0..self.frames.len()).any(|j| {
                        !self.void[j]
                            && self.past[i].contains(&j)
                            && matches!(self.op(j), Some(MemberOp::Add { device, .. }) if device == dev)
                    })
                };
                if let Some(MemberOp::RotateRecovery { new, .. }) = self.op(i)
                    && !self.lineage.contains(new)
                    && !added_as_device(new)
                {
                    let new = *new;
                    self.lineage.insert(new);
                    self.lineage_order.push(new);
                    self.retired.insert(author, i);
                    root_admit.insert(new, i);
                }
            }
        }
    }

    fn winners(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.frames.len())
            .filter(|&i| {
                matches!(self.op(i), Some(MemberOp::Remove { .. })) && self.authorized(i, &[])
            })
            .collect();
        order.sort_by_key(|&r| {
            let author = self.frames[r].header().author;
            let mut rank = self.seniority(author).unwrap();
            if rank.0 == 1 && self.target(r) == author {
                rank.0 = 2;
            }
            (rank, self.depth[r], self.frames[r].id())
        });
        assert!(order.len() <= 12, "reference model is exponential");
        (0..1usize << order.len())
            .rev()
            .map(|mask| {
                order
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| mask & (1 << (order.len() - 1 - bit)) != 0)
                    .map(|(_, &r)| r)
                    .collect::<Vec<_>>()
            })
            .find(|set| self.valid(set))
            .expect("empty set is always valid")
    }

    fn op(&self, i: usize) -> Option<&MemberOp> {
        self.frames[i].member_body().and_then(|b| b.op.as_ref())
    }

    fn target(&self, r: usize) -> DeviceId {
        match self.op(r) {
            Some(MemberOp::Remove { device, .. }) => *device,
            _ => panic!("not a remove"),
        }
    }

    fn admissions(&self, dev: DeviceId) -> Vec<usize> {
        (0..self.frames.len())
            .filter(|&i| {
                if self.void[i] || !self.rotation_ok[i] {
                    return false;
                }
                match self.op(i) {
                    Some(MemberOp::Create { .. }) => {
                        self.genesis == Some(i) && self.frames[i].header().author == dev
                    }
                    Some(MemberOp::Add { device, .. }) => {
                        *device == dev && !self.lineage.contains(&dev)
                    }
                    Some(MemberOp::RotateRecovery { new, .. }) => {
                        *new == dev && self.lineage.contains(&dev)
                    }
                    _ => false,
                }
            })
            .collect()
    }

    fn authorized(&self, i: usize, chosen: &[usize]) -> bool {
        if self.void[i] || !self.rotation_ok[i] {
            return false;
        }
        if self.genesis == Some(i) {
            return true;
        }
        let author = self.frames[i].header().author;
        // Cut by chosen removal of author.
        if chosen
            .iter()
            .any(|&r| r != i && self.target(r) == author && !self.past[r].contains(&i))
        {
            return false;
        }
        // Self-retired recovery root.
        if self
            .retired
            .get(&author)
            .is_some_and(|&r| r != i && !self.past[r].contains(&i))
        {
            return false;
        }
        // Author must have an authorized admission in past(i).
        if !self.admitted(author, i, chosen) {
            return false;
        }
        match self.op(i) {
            Some(MemberOp::Create { .. }) => false,
            Some(MemberOp::Add { device, .. }) => {
                !self.lineage.contains(device)
                    && !chosen
                        .iter()
                        .any(|&r| self.target(r) == *device && self.past[i].contains(&r))
            }
            Some(MemberOp::Remove { device, .. }) => {
                !self.lineage.contains(device) && self.admitted(*device, i, chosen)
            }
            Some(MemberOp::RotateRecovery { new, .. }) => {
                self.retired.get(&author) == Some(&i) && self.lineage.contains(new)
            }
            Some(MemberOp::Rewrap(_)) | None => true,
        }
    }

    fn admitted(&self, dev: DeviceId, i: usize, chosen: &[usize]) -> bool {
        self.admissions(dev)
            .into_iter()
            .any(|a| self.past[i].contains(&a) && self.authorized(a, chosen))
    }

    fn seniority(&self, dev: DeviceId) -> Option<(u8, u64, FrameId)> {
        let class = u8::from(!self.lineage.contains(&dev));
        self.admissions(dev)
            .into_iter()
            .filter(|&a| self.authorized(a, &[]))
            .map(|a| (class, self.depth[a], self.frames[a].id()))
            .min()
    }

    fn valid(&self, removals: &[usize]) -> bool {
        removals.iter().all(|&r| {
            self.authorized(r, removals)
                && !removals.iter().any(|&other| {
                    other != r
                        && self.target(other) == self.target(r)
                        && self.past[r].contains(&other)
                })
        })
    }

    fn solve(&self) -> RefState {
        let winners = self.winners();

        let mut devices: BTreeSet<DeviceId> = (0..self.frames.len())
            .filter(|&i| self.authorized(i, &winners))
            .filter_map(|i| match self.op(i) {
                Some(MemberOp::Add { device, .. }) => Some(*device),
                _ => None,
            })
            .collect();
        let has_data_chain = |author: DeviceId, tip_seq: u64, tip_id: FrameId| -> bool {
            if tip_id.is_zero() {
                return false;
            }
            let mut cur_seq = tip_seq;
            let mut cur_id = tip_id;
            loop {
                let Some(&f) = self.data_by_id.get(&cur_id) else {
                    return false;
                };
                let h = f.header();
                if h.author != author || h.seq != cur_seq {
                    return false;
                }
                if cur_seq == 0 {
                    return h.prev.is_zero();
                }
                cur_id = h.prev;
                cur_seq -= 1;
            }
        };
        let mut removed: BTreeMap<DeviceId, Option<u64>> = BTreeMap::new();
        let mut self_removed: BTreeSet<DeviceId> = BTreeSet::new();
        let mut pinned_data: BTreeMap<DeviceId, (u64, FrameId)> = BTreeMap::new();
        for &r in &winners {
            let remover = self.frames[r].header().author;
            if let Some(MemberOp::Remove {
                device,
                last_seen_seq,
                pinned_data: pin,
                ..
            }) = self.op(r)
            {
                devices.remove(device);
                if remover == *device {
                    self_removed.insert(*device);
                    let proven = match (*last_seen_seq, *pin) {
                        (Some(seq), Some(id)) if has_data_chain(*device, seq, id) => Some(seq),
                        _ => None,
                    };
                    removed.insert(*device, proven);
                    continue;
                }
                self_removed.remove(device);
                let cutoff = removed.entry(*device).or_default();
                *cutoff = (*cutoff).max(*last_seen_seq);
                if let (Some(seq), Some(id)) = (*last_seen_seq, *pin)
                    && pinned_data.get(device).is_none_or(|&(cur, _)| seq > cur)
                {
                    pinned_data.insert(*device, (seq, id));
                }
            }
        }
        let data_fork_seq: BTreeMap<DeviceId, u64> = self
            .raw_data_forks
            .iter()
            .filter_map(|(&a, seqs)| {
                ref_eff_fork(seqs, pinned_data.get(&a).map(|&(s, _)| s)).map(|s| (a, s))
            })
            .collect();

        let genesis_forked = (0..self.frames.len()).any(|i| {
            self.frames[i].header().seq == 0
                && matches!(self.op(i), Some(MemberOp::Create { .. }))
                && self.member_fork_seq.get(&self.frames[i].header().author) == Some(&0)
        });
        let retired_forked = self.retired.iter().any(|(root, &r)| {
            self.member_fork_seq
                .get(root)
                .is_some_and(|&s| s <= self.frames[r].header().seq)
        });
        let active_forked = self
            .lineage_order
            .last()
            .is_some_and(|r| self.member_fork_seq.contains_key(r) || data_fork_seq.contains_key(r));
        let recovery_frozen = genesis_forked || retired_forked || active_forked;
        let active_recovery = if recovery_frozen {
            None
        } else {
            self.lineage_order.last().copied()
        };

        let mut data_fork_ejected: BTreeSet<DeviceId> = BTreeSet::new();
        for (&author, &fork_seq) in &data_fork_seq {
            if self.lineage.contains(&author) {
                continue;
            }
            let was_active = devices.remove(&author);
            if was_active {
                data_fork_ejected.insert(author);
            }
            if was_active || removed.contains_key(&author) {
                let cap = fork_seq.checked_sub(1);
                removed
                    .entry(author)
                    .and_modify(|e| {
                        *e = match (*e, cap) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            _ => None,
                        };
                    })
                    .or_insert(cap);
            }
        }

        let mut authorized_frames = BTreeSet::new();
        for i in 0..self.frames.len() {
            match self.op(i) {
                Some(MemberOp::Remove { .. }) => {
                    if winners.contains(&i) {
                        authorized_frames.insert(self.frames[i].id());
                    }
                }
                _ => {
                    if self.authorized(i, &winners) {
                        authorized_frames.insert(self.frames[i].id());
                    }
                }
            }
        }

        RefState {
            devices,
            active_recovery,
            recovery_frozen,
            removed,
            data_fork_ejected,
            self_removed,
            authorized_frames,
        }
    }
}

pub(super) fn assert_matches_ref(
    vault: VaultId,
    frames: &[Frame],
    proofs: &[FraudProof],
) -> ResolvedMembership {
    let got = resolve(&vault, frames, proofs);
    let expected = RefGraph::build(vault, frames, proofs).solve();
    assert_eq!(got.devices, expected.devices, "devices mismatch");
    assert_eq!(
        got.active_recovery, expected.active_recovery,
        "active_recovery mismatch"
    );
    assert_eq!(
        got.recovery_frozen, expected.recovery_frozen,
        "recovery_frozen mismatch"
    );
    assert_eq!(got.removed, expected.removed, "removed mismatch");
    assert_eq!(
        got.data_fork_ejected, expected.data_fork_ejected,
        "data_fork_ejected mismatch"
    );
    assert_eq!(
        got.self_removed, expected.self_removed,
        "self_removed mismatch"
    );
    assert_eq!(
        got.authorized_frames, expected.authorized_frames,
        "authorized_frames mismatch"
    );
    got
}

pub(super) fn dummy_rotate(parents: Vec<EpochId>, recipient: DeviceId, tag: u8) -> Rotate {
    Rotate {
        suite: SUITE_X25519_WRAP,
        parents,
        commit: [tag; 32],
        back: Vec::new(),
        wraps: vec![(recipient, [tag; WRAP_LEN])],
    }
}

pub(super) fn shuffled<T: Clone>(items: &[T], mut seed: u64) -> Vec<T> {
    let mut out = items.to_vec();
    for i in (1..out.len()).rev() {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.swap(i, (seed as usize) % (i + 1));
    }
    out
}

// ============================================================================
// Named security tests for RotateRecovery, FraudProofs, and class = 0 lineage
// ============================================================================
