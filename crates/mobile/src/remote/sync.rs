//! Blind-store pull, push, checkpoint adoption, and garbage collection for `deadbolt-mobile`.

use std::collections::{BTreeMap, BTreeSet};

use deadbolt_core::v2::{
    Frame, FrameId, FrameKind, FraudProof, GcCheckpoint, GcFrame, LogKind, PackCommitment, plan_gc,
};
use deadbolt_core::{DeviceId, PackSite, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{
    Area, ObjStore, Outbox, RemoteAnomaly, RemoteIndex, RemotePath, SyncAnchor, check_fetched_as,
    check_self_rollback, plan_pull, plan_push, push, withheld,
};

use super::{RemoteBackend, remote_err, save_anchor};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, Result};

pub(crate) struct PullStep {
    pub pulled: u32,
    pub checkpoints: u32,
    pub rolled_back: bool,
    pub missing: BTreeSet<String>,
    pub anomalies: Vec<RemoteAnomaly>,
}

/// Executes the pull half of blind-store sync (`check_self_rollback` -> `plan_pull` ->
/// `judge` -> `apply_fetched` -> checkpoint adoption).
pub(crate) async fn pull_vault(
    engine: &mut Engine,
    remote: &RemoteBackend,
    vault: VaultId,
    anchor: &mut SyncAnchor,
) -> Result<PullStep> {
    let me = engine.id;
    let own: BTreeMap<(LogKind, u64), FrameId> = engine
        .held_vault(&vault)
        .map_err(MobileError::from_anyhow)?
        .frames()
        .filter(|f| f.header().author == me)
        .map(|f| ((f.header().kind.log_kind(), f.header().seq), f.id()))
        .collect();

    let mut anomalies = Vec::new();
    let mut rolled_back = false;
    for anomaly in check_self_rollback(remote, &vault, &me, anchor)
        .await
        .map_err(remote_err)?
    {
        if let RemoteAnomaly::SelfRollback(r) = &anomaly
            && r.conflicting.is_none()
        {
            let mut foreign = false;
            let mut torn = None;
            for path in &r.remote_ahead {
                let Some(bytes) = remote
                    .get(&path.to_name(), None)
                    .await
                    .map_err(remote_err)?
                else {
                    foreign = true;
                    break;
                };
                let local = |log, seq| own.get(&(log, seq)).copied();
                match check_fetched_as(anchor, &me, local, path, &bytes) {
                    Ok(_) => {}
                    Err(a @ RemoteAnomaly::Mismatched { .. }) => torn = torn.or(Some(a)),
                    Err(_) => {
                        foreign = true;
                        break;
                    }
                }
            }
            if !foreign {
                if let Some(m) = torn {
                    anomalies.push(m);
                }
                continue;
            }
        }
        rolled_back |= matches!(anomaly, RemoteAnomaly::SelfRollback(_));
        anomalies.push(anomaly);
    }

    let mut plan = plan_pull(remote, &vault, anchor, None)
        .await
        .map_err(remote_err)?;
    anomalies.extend(plan.anomalies.iter().cloned());
    let mut fetched = BTreeMap::new();
    for path in plan.fetch.iter().chain(&plan.verify) {
        if let Some(bytes) = remote
            .get(&path.to_name(), None)
            .await
            .map_err(remote_err)?
        {
            fetched.insert(*path, bytes);
        }
    }
    let mut missing = BTreeSet::new();
    for path in plan
        .fetch
        .iter()
        .chain(&plan.verify)
        .filter(|p| !fetched.contains_key(p))
    {
        missing.insert(path.to_name());
        plan.index.remove(path);
    }

    let local = |log, seq| own.get(&(log, seq)).copied();
    let judged = plan.judge(&vault, anchor, &me, local, &fetched);
    rolled_back |= judged
        .anomalies
        .iter()
        .any(|a| matches!(a, RemoteAnomaly::SelfRollback(_)));
    for a in &judged.anomalies {
        if !anomalies.contains(a) {
            anomalies.push(a.clone());
        }
    }

    let checkpoints: Vec<FrameId> = judged
        .frames
        .iter()
        .filter(|f| f.header().kind == FrameKind::Checkpoint)
        .map(Frame::id)
        .collect();
    let before = judged.frames.len();
    let applied = engine
        .apply_fetched(vault, judged.frames.clone(), judged.proofs.clone())
        .map_err(MobileError::from_anyhow)?;
    engine
        .save_proofs(&vault)
        .map_err(MobileError::from_anyhow)?;
    engine
        .judge_checkpoints(vault)
        .map_err(MobileError::from_anyhow)?;
    let pulled = applied.min(before) as u32;

    let mut ckpt_count = 0u32;
    for id in checkpoints {
        let found = {
            let v = engine
                .held_vault(&vault)
                .map_err(MobileError::from_anyhow)?;
            v.checkpoints()
                .find(|(f, _)| f.id == id)
                .and_then(|(f, payload)| {
                    let frontier = payload.frontier_map();
                    if v.is_disputed(&id) || v.contradicts(&frontier) {
                        return None;
                    }
                    let needs_pack = !v.holds_frontier(&frontier);
                    let key = v.epoch_key(&f.epoch)?.clone();
                    let site = PackSite {
                        vault,
                        author: f.author,
                        seq: f.seq,
                        epoch: f.epoch,
                        key,
                    };
                    Some((frontier, payload.pack_hash, needs_pack, site))
                })
        };
        let Some((frontier, pack_hash, needs_pack, site)) = found else {
            continue;
        };
        if needs_pack {
            let name = RemotePath::Pack {
                vault,
                hash: pack_hash,
            }
            .to_name();
            let Some(sealed) = remote.get(&name, None).await.map_err(remote_err)? else {
                anomalies.push(RemoteAnomaly::Mismatched {
                    name,
                    reason: "a checkpoint's pack is missing",
                });
                continue;
            };
            let v = engine
                .held_vault(&vault)
                .map_err(MobileError::from_anyhow)?;
            let pack = open_sealed_pack(&sealed, vault, &|e| v.epoch_key(e).cloned())?;
            if !v.verify_base(&id, &pack, &sealed) {
                anomalies.push(RemoteAnomaly::Mismatched {
                    name,
                    reason: "a pack its checkpoint does not commit to",
                });
                continue;
            }
            engine
                .adopt_pack(vault, id, pack, &sealed, &site)
                .map_err(MobileError::from_anyhow)?;
        }
        match anchor.adopt_checkpoint(&frontier) {
            Ok(()) => ckpt_count += 1,
            Err(a) => anomalies.push(a),
        }
    }

    let held: BTreeSet<FrameId> = engine
        .held_vault(&vault)
        .map_err(MobileError::from_anyhow)?
        .frames()
        .map(Frame::id)
        .collect();
    for frame in judged.frames.iter().filter(|f| held.contains(&f.id())) {
        if let Err(a) = anchor.observe(frame) {
            anomalies.push(a);
        }
    }
    for proof in &judged.proofs {
        anchor.note_fraud(proof.proof_hash());
    }
    anomalies.extend(plan.confirm_deferred(anchor));
    anomalies.extend(judged.confirm_deferred(anchor));

    Ok(PullStep {
        pulled,
        checkpoints: ckpt_count,
        rolled_back,
        missing,
        anomalies,
    })
}

/// Executes the push + GC half of blind-store sync, including `approve::gc_expired`.
pub(crate) async fn push_and_collect_vault(
    engine: &mut Engine,
    remote: &RemoteBackend,
    vault: VaultId,
    anchor: &mut SyncAnchor,
    missing: &BTreeSet<String>,
    now_unix: u64,
    anomalies: &mut Vec<RemoteAnomaly>,
) -> Result<(u32, u32)> {
    let listed: BTreeSet<String> = remote
        .list(&area_prefix(&vault, Area::Pack), None)
        .await
        .map_err(remote_err)?
        .into_iter()
        .collect();
    let pack_listed = |hash: [u8; 32]| listed.contains(&RemotePath::Pack { vault, hash }.to_name());
    let base_hash = |v: &Vault| {
        let id = v.base_checkpoint()?;
        v.checkpoints()
            .find(|(f, _)| f.id == id)
            .map(|(_, p)| p.pack_hash)
    };
    {
        let v = engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
        if let Some(base) = base_hash(v) {
            let local = engine
                .store()
                .packs()
                .and_then(|p| p.load_pack(vault).ok().flatten())
                .map(|b| PackCommitment::of(&b).hash);
            if !pack_listed(base) && local != Some(base) && v.is_member(&engine.id) {
                engine.checkpoint(vault).map_err(MobileError::from_anyhow)?;
            }
        }
    }

    let outbox = {
        let v = engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
        let local = engine
            .store()
            .packs()
            .map(|p| p.load_pack(vault))
            .transpose()
            .map_err(MobileError::from_anyhow)?
            .flatten();
        let local_hash = local.as_ref().map(|b| PackCommitment::of(b).hash);
        let base_me = v
            .base_checkpoint()
            .and_then(|id| v.checkpoints().find(|(f, _)| f.id == id))
            .and_then(|(_, p)| p.frontier_map().get(&engine.id).map(|(seq, _)| *seq));
        let superseded: BTreeSet<FrameId> = v
            .checkpoints()
            .filter(|(f, p)| {
                f.author == engine.id
                    && Some(p.pack_hash) != local_hash
                    && !pack_listed(p.pack_hash)
                    && base_me.is_some_and(|seq| f.seq <= seq)
            })
            .map(|(f, _)| f.id)
            .collect();
        let frames: Vec<Frame> = v
            .frames()
            .filter(|f| {
                let h = f.header();
                let log = h.kind.log_kind();
                let collected = log == LogKind::Data
                    && anchor.compacted.get(&h.author).is_some_and(|c| h.seq <= *c);
                !collected
                    && !superseded.contains(&f.id())
                    && anchor
                        .tip(log, &h.author)
                        .is_none_or(|(seq, _)| h.seq > seq)
            })
            .cloned()
            .collect();
        let mut wanted: BTreeSet<[u8; 32]> = v
            .checkpoints()
            .filter(|(f, _)| frames.iter().any(|x| x.id() == f.id))
            .map(|(_, p)| p.pack_hash)
            .collect();
        wanted.extend(base_hash(v).filter(|h| !pack_listed(*h)));
        let mut packs = Vec::new();
        if let (Some(sealed), Some(hash)) = (local, local_hash)
            && wanted.contains(&hash)
        {
            packs.push((hash, sealed));
        }
        let frauds = v
            .proofs()
            .iter()
            .filter(|p| !anchor.frauds.contains(&p.proof_hash()))
            .cloned()
            .collect();
        Outbox {
            blobs: Vec::new(),
            packs,
            frauds,
            frames,
        }
    };

    let mut pushed_frames = outbox.frames.clone();
    let frauds: Vec<[u8; 32]> = outbox.frauds.iter().map(FraudProof::proof_hash).collect();
    let plan = plan_push(&vault, outbox).map_err(remote_err)?;
    let res = push(remote, &plan).await.map_err(remote_err)?;
    let pushed = (res.created + res.repaired) as u32;
    if let Some(stop) = res.stopped {
        anomalies.push(stop);
        return Ok((pushed, 0));
    }
    pushed_frames.sort_by_key(|f| {
        let h = f.header();
        (h.kind.log_kind(), h.author, h.seq)
    });
    for frame in &pushed_frames {
        if let Err(a) = anchor.observe(frame) {
            anomalies.push(a);
        }
    }
    for hash in frauds {
        anchor.note_fraud(hash);
    }

    let names: Vec<String> = remote
        .list(&area_prefix(&vault, Area::Data), None)
        .await
        .map_err(remote_err)?
        .into_iter()
        .filter(|n| !missing.contains(n))
        .collect();
    let index = RemoteIndex::from_names(&vault, &names);
    {
        let v = engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
        anomalies.extend(withheld(
            v.member_clocks().values(),
            &index,
            &anchor.compacted,
        ));
    }

    let now_ms = now_unix.saturating_mul(1000);
    let collected = collect_gc(engine, remote, vault, anchor, &index, now_ms).await?;
    drop(
        deadbolt_remote::approve::gc_expired(
            remote,
            vault,
            now_ms,
            deadbolt_remote::approve::DEFAULT_GC_TTL_MS,
        )
        .await,
    );
    crate::pair::gc_expired_invites(remote, vault, now_ms).await;
    Ok((pushed, collected))
}

async fn collect_gc(
    engine: &Engine,
    remote: &RemoteBackend,
    vault: VaultId,
    anchor: &mut SyncAnchor,
    index: &RemoteIndex,
    now_ms: u64,
) -> Result<u32> {
    let packs = remote
        .list(&area_prefix(&vault, Area::Pack), None)
        .await
        .map_err(remote_err)?;
    let gc = {
        let v = engine
            .held_vault(&vault)
            .map_err(MobileError::from_anyhow)?;
        let (Some(base), Some(base_id)) = (v.base(), v.base_checkpoint()) else {
            return Ok(0);
        };
        let stored = |hash: [u8; 32]| packs.contains(&RemotePath::Pack { vault, hash }.to_name());
        let checkpoints: Vec<GcCheckpoint> = v
            .checkpoints()
            .filter(|(f, p)| f.id == base_id && !v.is_disputed(&f.id) && stored(p.pack_hash))
            .filter(|(_, p)| p.frontier_map() == base.meta.frontier)
            .map(|(f, _)| GcCheckpoint {
                id: f.id,
                author: f.author,
                seq: f.seq,
                first_seen_ms: now_ms,
                meta: base.meta.clone(),
            })
            .collect();
        let listed = |author: &DeviceId, seq: u64| {
            index
                .streams
                .get(&(LogKind::Data, *author))
                .is_some_and(|s| s.contains_key(&seq))
        };
        let frames: Vec<(GcFrame, FrameKind)> = v
            .frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Data)
            .filter(|f| listed(&f.header().author, f.header().seq))
            .map(|f| {
                let h = f.header();
                (
                    GcFrame {
                        id: f.id(),
                        author: h.author,
                        seq: h.seq,
                    },
                    h.kind,
                )
            })
            .collect();
        let gc_frames: Vec<GcFrame> = frames.iter().map(|(f, _)| *f).collect();
        let plan = plan_gc(
            now_ms,
            v.membership(),
            &v.member_clocks(),
            &checkpoints,
            v.disputes(),
            &gc_frames,
            &anchor.compacted,
        );
        if plan.base.is_none() {
            return Ok(0);
        }
        let del: BTreeSet<FrameId> = plan.delete_frames.into_iter().collect();
        let names: Vec<String> = frames
            .iter()
            .filter(|(f, _)| del.contains(&f.id))
            .map(|(f, kind)| RemotePath::frame(vault, *kind, f.author, f.seq).to_name())
            .collect();
        (base.meta.frontier.clone(), names)
    };
    if anchor.adopt_checkpoint(&gc.0).is_err() {
        return Ok(0);
    }
    save_anchor(engine.store(), &vault, anchor)?;
    for name in &gc.1 {
        remote.delete(name).await.map_err(remote_err)?;
    }
    Ok(gc.1.len() as u32)
}
