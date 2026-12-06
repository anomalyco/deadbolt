//! Blind-store pull, push, checkpoint anti-withholding gate (`collected_behind`),
//! self-rollback preflight, and garbage collection for `deadbolt-mobile`.

use std::collections::{BTreeMap, BTreeSet};

use deadbolt_core::v2::{
    Frame, FrameId, FrameKind, FraudProof, GcCheckpoint, GcFrame, LogKind, PackCommitment, plan_gc,
};
use deadbolt_core::{DeviceId, PackSite, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{
    Area, ObjStore, Outbox, OwnAhead, RemoteAnomaly, RemoteIndex, RemotePath, SyncAnchor,
    check_self_rollback, collected_behind, own_frames_ahead, plan_pull, plan_push, push, withheld,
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

fn own_stream_map(engine: &Engine, vault: &VaultId) -> Result<BTreeMap<(LogKind, u64), FrameId>> {
    let me = engine.id;
    Ok(engine
        .held_vault(vault)
        .map_err(MobileError::from_anyhow)?
        .frames()
        .filter(|f| f.header().author == me)
        .map(|f| ((f.header().kind.log_kind(), f.header().seq), f.id()))
        .collect())
}

/// Runs the self-rollback check BEFORE any local outbox drain or checkpoint
/// signing so a backup-restored / cloned device refuses to author new frames.
async fn preflight_self_rollback(
    engine: &Engine,
    remote: &RemoteBackend,
    vault: VaultId,
    anchor: &SyncAnchor,
) -> Result<(bool, Vec<RemoteAnomaly>)> {
    let me = engine.id;
    let own = own_stream_map(engine, &vault)?;
    let mut anomalies = Vec::new();
    let mut rolled_back = false;
    for anomaly in check_self_rollback(remote, &vault, &me, anchor)
        .await
        .map_err(remote_err)?
    {
        if let RemoteAnomaly::SelfRollback(r) = &anomaly
            && r.conflicting.is_none()
        {
            match own_frames_ahead(remote, anchor, &me, &own, &r.remote_ahead)
                .await
                .map_err(remote_err)?
            {
                OwnAhead::Ours => continue,
                OwnAhead::Torn(mismatch) => {
                    anomalies.push(mismatch);
                    continue;
                }
                OwnAhead::Foreign => {}
            }
        }
        rolled_back |= matches!(anomaly, RemoteAnomaly::SelfRollback(_));
        anomalies.push(anomaly);
    }
    Ok((rolled_back, anomalies))
}

fn observe_held_progress(
    engine: &Engine,
    vault: VaultId,
    frames: &[Frame],
    proofs: &[FraudProof],
    anchor: &mut SyncAnchor,
    anomalies: &mut Vec<RemoteAnomaly>,
) -> Result<()> {
    let held: BTreeSet<FrameId> = engine
        .held_vault(&vault)
        .map_err(MobileError::from_anyhow)?
        .frames()
        .map(Frame::id)
        .collect();
    for frame in frames.iter().filter(|f| held.contains(&f.id())) {
        if let Err(a) = anchor.observe(frame) {
            anomalies.push(a);
        }
    }
    for proof in proofs {
        anchor.note_fraud(proof.proof_hash());
    }
    Ok(())
}

/// Executes the pull half of blind-store sync (`check_self_rollback` -> `plan_pull` ->
/// `judge` -> `apply_fetched` -> `collected_behind`-gated checkpoint adoption).
pub(crate) async fn pull_vault(
    engine: &mut Engine,
    remote: &RemoteBackend,
    vault: VaultId,
    anchor: &mut SyncAnchor,
) -> Result<PullStep> {
    let me = engine.id;
    let own = own_stream_map(engine, &vault)?;
    let (mut rolled_back, mut anomalies) =
        preflight_self_rollback(engine, remote, vault, anchor).await?;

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
    let pre_pull_anchor = anchor.clone();

    // R2 Finding #1: When self-rollback is detected, ingest fetched frames
    // passively (ingest_fetched) and skip judge_checkpoints + checkpoint
    // adoption so this replica NEVER signs Checkpoint or Dispute frames.
    let applied = if rolled_back {
        engine.ingest_fetched(vault, judged.frames.clone(), judged.proofs.clone())
    } else {
        engine.apply_fetched(vault, judged.frames.clone(), judged.proofs.clone())
    }
    .map_err(MobileError::from_anyhow)?;
    let pulled = applied.min(before) as u32;

    // R2 Finding #2: Once ingest_fetched/apply_fetched durably commits
    // accepted frames to disk, EVERY subsequent exit path (save_proofs,
    // judge_checkpoints, pack download, adopt_pack) MUST advance anchor
    // for durably held frames while collected_behind still reads pre_pull_anchor.
    let mut proofs_durable = judged.proofs.is_empty();
    let post_apply: Result<u32> = async {
        if !judged.proofs.is_empty() {
            engine
                .save_proofs(&vault)
                .map_err(MobileError::from_anyhow)?;
            proofs_durable = true;
        }
        if rolled_back {
            return Ok(0);
        }
        engine
            .judge_checkpoints(vault)
            .map_err(MobileError::from_anyhow)?;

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
                        let collected = !needs_pack
                            || collected_behind(v, &plan.index, &pre_pull_anchor, f, payload, me);
                        let key = v.epoch_key(&f.epoch)?.clone();
                        let site = PackSite {
                            vault,
                            author: f.author,
                            seq: f.seq,
                            epoch: f.epoch,
                            key,
                        };
                        Some((frontier, payload.pack_hash, needs_pack, collected, site))
                    })
            };
            let Some((frontier, pack_hash, needs_pack, collected, site)) = found else {
                continue;
            };
            if needs_pack {
                let name = RemotePath::Pack {
                    vault,
                    hash: pack_hash,
                }
                .to_name();
                if !collected {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a checkpoint covers frames the store still lists or never showed",
                    });
                    continue;
                }
                let sealed = remote.get(&name, None).await.map_err(remote_err)?;
                let Some(sealed) = sealed else {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a checkpoint's pack is missing",
                    });
                    continue;
                };
                let v = engine
                    .held_vault(&vault)
                    .map_err(MobileError::from_anyhow)?;
                let Ok(pack) = open_sealed_pack(&sealed, vault, &|e| v.epoch_key(e).cloned())
                else {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a pack could not be opened",
                    });
                    continue;
                };
                if !v.verify_base(&id, &pack, &sealed) {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a pack its checkpoint does not commit to",
                    });
                    continue;
                };
                engine
                    .adopt_pack(vault, id, pack, &sealed, &site)
                    .map_err(MobileError::from_anyhow)?;
            }
            match anchor.adopt_checkpoint(&frontier) {
                Ok(()) => ckpt_count += 1,
                Err(a) => anomalies.push(a),
            }
        }
        Ok(ckpt_count)
    }
    .await;

    let durable_proofs = if proofs_durable {
        judged.proofs.as_slice()
    } else {
        &[]
    };
    let ckpt_count = match post_apply {
        Ok(count) => {
            observe_held_progress(
                engine,
                vault,
                &judged.frames,
                durable_proofs,
                anchor,
                &mut anomalies,
            )?;
            count
        }
        Err(err) => {
            let mut discarded = Vec::new();
            drop(observe_held_progress(
                engine,
                vault,
                &judged.frames,
                durable_proofs,
                anchor,
                &mut discarded,
            ));
            return Err(err);
        }
    };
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
        // Every uncollected frame above `anchor` must be pushed so this device's
        // remote stream stays contiguous from seq 0 even across multiple offline
        // AutoFill repacks; superseded packs themselves need not be uploaded.
        let frames: Vec<Frame> = v
            .frames()
            .filter(|f| {
                let h = f.header();
                let log = h.kind.log_kind();
                let collected = log == LogKind::Data
                    && anchor.compacted.get(&h.author).is_some_and(|c| h.seq <= *c);
                !collected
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
