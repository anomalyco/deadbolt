//! Blind-store pull, push, checkpoint anti-withholding gate (`collected_behind`),
//! self-rollback detection, and garbage collection for `MobileSession`,
//! structured so network I/O NEVER holds `MobileSession`'s mutex.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use deadbolt_core::v2::{
    Frame, FrameId, FrameKind, FraudProof, GcCheckpoint, GcFrame, LogKind, PackCommitment, plan_gc,
};
use deadbolt_core::{DeviceId, PackSite, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{
    Area, Judged, ObjStore, Outbox, OwnAhead, PullPlan, RemoteAnomaly, RemoteIndex, RemotePath,
    SyncAnchor, check_self_rollback, collected_behind, own_frames_ahead, plan_pull, plan_push,
    push, withheld,
};
use tokio::sync::watch;

use super::{
    REMOTE_CONCURRENCY, RemoteBackend, SavedRemote, describe_anomaly, remote_err, save_anchor,
    save_saved, try_map_concurrent,
};
use crate::session::MobileSession;
use crate::session::drain::drain_vault_outbox;
use crate::session::outbox::{empty_sync_report, repack_vault};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, MobileSyncReport, Result};

pub(crate) const SYNC_PASS_BUDGET: Duration = Duration::from_secs(60);

type OwnStreamMap = BTreeMap<(LogKind, u64), FrameId>;

#[cfg(test)]
type PostPullHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
fn post_pull_hooks() -> &'static Mutex<std::collections::HashMap<VaultId, PostPullHook>> {
    static MAP: std::sync::OnceLock<Mutex<std::collections::HashMap<VaultId, PostPullHook>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
pub(crate) fn set_post_pull_hook_for_test(vault: VaultId, hook: Option<PostPullHook>) {
    let mut map = post_pull_hooks()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match hook {
        Some(h) => {
            map.insert(vault, h);
        }
        None => {
            map.remove(&vault);
        }
    }
}

#[cfg(test)]
fn fire_post_pull_hook(vault: VaultId) {
    let hook = post_pull_hooks()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&vault);
    if let Some(hook) = hook {
        hook();
    }
}

impl MobileSession {
    #[expect(
        clippy::too_many_arguments,
        reason = "serialized per-vault sync state across lock-free HTTP phases"
    )]
    pub(crate) fn sync_vault_remote(
        &self,
        g: u64,
        vault: VaultId,
        start_rev: u64,
        mut rev_rx: watch::Receiver<u64>,
        deadline: Instant,
        mut saved_remote: SavedRemote,
        remote: RemoteBackend,
        mut anchor: SyncAnchor,
        now_unix: u64,
    ) -> Result<MobileSyncReport> {
        let (me, own, already_rolled_back) = {
            let s = self.commit_vault_sync(g, vault, start_rev)?;
            let me = s.engine.id;
            let own: OwnStreamMap = s
                .engine
                .held_vault(&vault)
                .map_err(MobileError::from_anyhow)?
                .frames()
                .filter(|f| f.header().author == me)
                .map(|f| ((f.header().kind.log_kind(), f.header().seq), f.id()))
                .collect();
            (me, own, s.is_self_rolled_back(vault))
        };

        let (plan, judged, fetched_rolled_back, missing, mut anomalies) = self
            .run_vault_net_until(
                g,
                &mut rev_rx,
                start_rev,
                deadline,
                fetch_pull_network(&remote, vault, me, &own, &anchor),
            )?;
        let rolled_back = already_rolled_back || fetched_rolled_back;

        let (pulled, mut checkpoints, needed_packs, durable_proofs) = {
            let mut s = self.commit_vault_sync(g, vault, start_rev)?;
            if rolled_back {
                s.mark_self_rolled_back(vault)?;
            }
            apply_pulled_frames(
                &mut s.engine,
                vault,
                &mut anchor,
                &plan,
                &judged,
                rolled_back,
                &mut anomalies,
            )?
        };

        #[cfg(test)]
        fire_post_pull_hook(vault);

        if !needed_packs.is_empty() {
            let remote_ref = &remote;
            let pack_names: Vec<String> = needed_packs
                .iter()
                .map(|(_, _, name, _)| name.clone())
                .collect();
            let fetched_bytes =
                self.run_vault_net_until(g, &mut rev_rx, start_rev, deadline, async {
                    try_map_concurrent(pack_names, REMOTE_CONCURRENCY, |name| async move {
                        remote_ref.get(&name, None).await.map_err(remote_err)
                    })
                    .await
                })?;
            let mut s = self.commit_vault_sync(g, vault, start_rev)?;
            let proofs_slice = if durable_proofs {
                judged.proofs.as_slice()
            } else {
                &[]
            };
            let res: Result<u32> = (|| {
                let mut added = 0u32;
                for ((id, frontier, name, site), maybe_sealed) in
                    needed_packs.into_iter().zip(fetched_bytes)
                {
                    let Some(sealed) = maybe_sealed else {
                        anomalies.push(RemoteAnomaly::Mismatched {
                            name,
                            reason: "a checkpoint's pack is missing",
                        });
                        continue;
                    };
                    let v = s
                        .engine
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
                    }
                    s.engine
                        .adopt_pack(vault, id, pack, &sealed, &site)
                        .map_err(MobileError::from_anyhow)?;
                    match anchor.adopt_checkpoint(&frontier) {
                        Ok(()) => added += 1,
                        Err(a) => anomalies.push(a),
                    }
                }
                Ok(added)
            })();
            match res {
                Ok(added) => {
                    checkpoints += added;
                    observe_held_progress(
                        &s.engine,
                        vault,
                        &judged.frames,
                        proofs_slice,
                        &mut anchor,
                        &mut anomalies,
                    )?;
                    anomalies.extend(plan.confirm_deferred(&anchor));
                    anomalies.extend(judged.confirm_deferred(&anchor));
                    save_anchor(s.engine.store(), &vault, &anchor)?;
                }
                Err(err) => {
                    save_progress_best_effort(
                        &s.engine,
                        vault,
                        &judged.frames,
                        proofs_slice,
                        &mut anchor,
                    );
                    return Err(err);
                }
            }
        }

        if rolled_back {
            let mut anomaly_texts: Vec<String> = anomalies.iter().map(describe_anomaly).collect();
            if already_rolled_back
                && !anomalies
                    .iter()
                    .any(|a| matches!(a, RemoteAnomaly::SelfRollback(_)))
            {
                anomaly_texts.push(
                    "this device previously detected self-rollback on this vault and remains read-only"
                        .into(),
                );
            }
            return Ok(MobileSyncReport {
                pulled,
                checkpoints,
                self_rolled_back: true,
                anomalies: anomaly_texts,
                ..empty_sync_report(vault)
            });
        }

        let listed_packs: BTreeSet<String> = self
            .run_vault_net_until(g, &mut rev_rx, start_rev, deadline, async {
                remote
                    .list(&area_prefix(&vault, Area::Pack), None)
                    .await
                    .map_err(remote_err)
            })?
            .into_iter()
            .collect();

        let (drained_outbox, rejected_outbox, repack, outbox, mut pushed_frames, frauds) = {
            let mut s = self.commit_vault_sync(g, vault, start_rev)?;
            let (drained, rejected) = drain_vault_outbox(&mut s, vault, now_unix)?;
            let repack = repack_vault(&mut s, vault, now_unix).ok();
            let (outbox, pf, fr) =
                prepare_push_outbox(&mut s.engine, vault, &anchor, &listed_packs)?;
            (drained, rejected, repack, outbox, pf, fr)
        };
        if pulled > 0 || drained_outbox > 0 {
            // Frames this device just committed (pulled or drained) may be
            // missing from peers only reachable directly.
            self.state.push_changes();
        }

        let (push_report, post_lists) =
            self.run_vault_net_until(g, &mut rev_rx, start_rev, deadline, async {
                let push_plan = plan_push(&vault, outbox).map_err(remote_err)?;
                let res = push(&remote, &push_plan).await.map_err(remote_err)?;
                if res.stopped.is_some() {
                    return Ok((res, Ok((Vec::new(), Vec::new()))));
                }
                let lists = tokio::try_join!(
                    async {
                        remote
                            .list(&area_prefix(&vault, Area::Data), None)
                            .await
                            .map_err(remote_err)
                    },
                    async {
                        remote
                            .list(&area_prefix(&vault, Area::Pack), None)
                            .await
                            .map_err(remote_err)
                    },
                );
                Ok((res, lists))
            })?;

        let (pushed, gc_names, push_rolled_back) = {
            let mut s = self.commit_vault_sync(g, vault, start_rev)?;
            let pushed = (push_report.created + push_report.repaired) as u32;
            if let Some(stop) = push_report.stopped {
                let is_rb = matches!(stop, RemoteAnomaly::SelfRollback(_));
                anomalies.push(stop);
                if is_rb {
                    s.mark_self_rolled_back(vault)?;
                }
                save_anchor(s.engine.store(), &vault, &anchor)?;
                (pushed, Vec::new(), is_rb)
            } else {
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
                let (data_names, pack_names) = match post_lists {
                    Ok(lists) => lists,
                    Err(err) => {
                        drop(save_anchor(s.engine.store(), &vault, &anchor));
                        return Err(err);
                    }
                };
                let names: Vec<String> = data_names
                    .into_iter()
                    .filter(|n| !missing.contains(n))
                    .collect();
                let index = RemoteIndex::from_names(&vault, &names);
                let v = s
                    .engine
                    .held_vault(&vault)
                    .map_err(MobileError::from_anyhow)?;
                anomalies.extend(withheld(
                    v.member_clocks().values(),
                    &index,
                    &anchor.compacted,
                ));
                let gc_names = plan_vault_gc(
                    v,
                    vault,
                    &mut anchor,
                    &index,
                    &pack_names,
                    now_unix.saturating_mul(1000),
                );
                save_anchor(s.engine.store(), &vault, &anchor)?;
                (pushed, gc_names, false)
            }
        };

        if push_rolled_back {
            return Ok(MobileSyncReport {
                drained_outbox,
                rejected_outbox,
                pulled,
                pushed,
                checkpoints,
                collected: 0,
                self_rolled_back: true,
                anomalies: anomalies.iter().map(describe_anomaly).collect(),
                repack: None,
                ..empty_sync_report(vault)
            });
        }

        let remote_ref = &remote;
        let gc_count = gc_names.len() as u32;
        let collected = self.run_vault_net_until(g, &mut rev_rx, start_rev, deadline, async {
            try_map_concurrent(gc_names, REMOTE_CONCURRENCY, |name| async move {
                remote_ref.delete(&name).await.map_err(remote_err)
            })
            .await?;
            let now_ms = now_unix.saturating_mul(1000);
            drop(
                deadbolt_remote::approve::gc_expired(
                    &remote,
                    vault,
                    now_ms,
                    deadbolt_remote::approve::DEFAULT_GC_TTL_MS,
                )
                .await,
            );
            crate::pair::gc_expired_invites(&remote, vault, now_ms).await;
            Ok(gc_count)
        })?;

        {
            let s = self.commit_vault_sync(g, vault, start_rev)?;
            saved_remote.last_sync = Some(now_unix);
            save_saved(s.engine.store(), &vault, Some(&saved_remote))?;
        }

        Ok(MobileSyncReport {
            drained_outbox,
            rejected_outbox,
            pulled,
            pushed,
            checkpoints,
            collected,
            anomalies: anomalies.iter().map(describe_anomaly).collect(),
            repack,
            ..empty_sync_report(vault)
        })
    }
}

async fn fetch_pull_network(
    remote: &RemoteBackend,
    vault: VaultId,
    me: DeviceId,
    own: &OwnStreamMap,
    anchor: &SyncAnchor,
) -> Result<(PullPlan, Judged, bool, BTreeSet<String>, Vec<RemoteAnomaly>)> {
    let mut anomalies = Vec::new();
    let mut rolled_back = false;
    for anomaly in check_self_rollback(remote, &vault, &me, anchor)
        .await
        .map_err(remote_err)?
    {
        if let RemoteAnomaly::SelfRollback(r) = &anomaly
            && r.conflicting.is_none()
        {
            match own_frames_ahead(remote, anchor, &me, own, &r.remote_ahead)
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

    let mut plan = plan_pull(remote, &vault, anchor, None)
        .await
        .map_err(remote_err)?;
    anomalies.extend(plan.anomalies.iter().cloned());
    let paths: Vec<RemotePath> = plan.fetch.iter().chain(&plan.verify).copied().collect();
    let fetched: BTreeMap<RemotePath, Vec<u8>> =
        try_map_concurrent(paths, REMOTE_CONCURRENCY, |path| async move {
            let bytes = remote
                .get(&path.to_name(), None)
                .await
                .map_err(remote_err)?;
            Ok((path, bytes))
        })
        .await?
        .into_iter()
        .filter_map(|(path, bytes)| bytes.map(|b| (path, b)))
        .collect();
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
    Ok((plan, judged, rolled_back, missing, anomalies))
}

type PendingPackTuple = (
    FrameId,
    BTreeMap<DeviceId, (u64, FrameId)>,
    String,
    PackSite,
);

/// Applies `judged` into `engine` AND persists `SyncAnchor` progress on ALL exits
/// (including `ingest_fetched` / `apply_fetched` post-commit metadata errors such
/// as `save_removed`, AND on every successful return BEFORE releasing the session mutex).
fn apply_pulled_frames(
    engine: &mut Engine,
    vault: VaultId,
    anchor: &mut SyncAnchor,
    plan: &PullPlan,
    judged: &Judged,
    rolled_back: bool,
    anomalies: &mut Vec<RemoteAnomaly>,
) -> Result<(u32, u32, Vec<PendingPackTuple>, bool)> {
    let me = engine.id;
    let frames = &judged.frames;
    let proofs = &judged.proofs;
    let checkpoints: Vec<FrameId> = frames
        .iter()
        .filter(|f| f.header().kind == FrameKind::Checkpoint)
        .map(Frame::id)
        .collect();
    // Keep pre-pull anchor snapshot strictly for `collected_behind` anti-withholding checks!
    let pre_pull_anchor = anchor.clone();

    let ingest_res = if rolled_back {
        engine.ingest_fetched(vault, frames.clone(), proofs.clone())
    } else {
        engine.apply_fetched(vault, frames.clone(), proofs.clone())
    }
    .map_err(MobileError::from_anyhow);
    let applied = match ingest_res {
        Ok(n) => n,
        Err(err) => {
            // `commit_tx` may have durably appended frames before failing in a
            // post-append step such as `save_removed` (`engine/src/state.rs:344-350`).
            // Record any frames now held by `vault` into `anchor` (`proofs` excluded
            // because `save_proofs` has not run yet).
            save_progress_best_effort(engine, vault, frames, &[], anchor);
            return Err(err);
        }
    };
    let pulled = applied.min(frames.len()) as u32;

    let mut proofs_durable = proofs.is_empty();
    let step_res: Result<(u32, Vec<PendingPackTuple>)> = (|| {
        if !proofs.is_empty() {
            engine
                .save_proofs(&vault)
                .map_err(MobileError::from_anyhow)?;
            proofs_durable = true;
        }
        if rolled_back {
            return Ok((0, Vec::new()));
        }
        engine
            .judge_checkpoints(vault)
            .map_err(MobileError::from_anyhow)?;

        let mut ckpt_count = 0u32;
        let mut needed_packs = Vec::new();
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
                            push_records: v.push_record_ids().clone(),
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
                needed_packs.push((id, frontier, name, site));
            } else {
                match anchor.adopt_checkpoint(&frontier) {
                    Ok(()) => ckpt_count += 1,
                    Err(a) => anomalies.push(a),
                }
            }
        }
        Ok((ckpt_count, needed_packs))
    })();

    let durable_slice = if proofs_durable {
        proofs.as_slice()
    } else {
        &[]
    };
    match step_res {
        Ok((ckpt_count, needed_packs)) => {
            if needed_packs.is_empty() {
                // Persist full accepted `SyncAnchor` progress INSIDE this critical
                // section BEFORE releasing the session mutex!
                observe_held_progress(engine, vault, frames, durable_slice, anchor, anomalies)?;
                anomalies.extend(plan.confirm_deferred(anchor));
                anomalies.extend(judged.confirm_deferred(anchor));
                save_anchor(engine.store(), &vault, anchor)?;
            } else {
                // Persist contiguous accepted frame/proof progress BEFORE releasing
                // the mutex to download checkpoint packs over HTTP (holding back
                // data frames at or above an un-adopted checkpoint's seq until its
                // pack is verified).
                let pending_floors: BTreeMap<DeviceId, u64> =
                    needed_packs
                        .iter()
                        .fold(BTreeMap::new(), |mut acc, (_, _, _, site)| {
                            acc.entry(site.author)
                                .and_modify(|s| *s = (*s).min(site.seq))
                                .or_insert(site.seq);
                            acc
                        });
                let pre_ckpt: Vec<Frame> = frames
                    .iter()
                    .filter(|f| {
                        let h = f.header();
                        h.kind.log_kind() != LogKind::Data
                            || pending_floors.get(&h.author).is_none_or(|&fl| h.seq < fl)
                    })
                    .cloned()
                    .collect();
                let mut partial = anchor.clone();
                let mut discarded = Vec::new();
                observe_held_progress(
                    engine,
                    vault,
                    &pre_ckpt,
                    durable_slice,
                    &mut partial,
                    &mut discarded,
                )?;
                save_anchor(engine.store(), &vault, &partial)?;
            }
            Ok((pulled, ckpt_count, needed_packs, proofs_durable))
        }
        Err(err) => {
            save_progress_best_effort(engine, vault, frames, durable_slice, anchor);
            Err(err)
        }
    }
}

fn save_progress_best_effort(
    engine: &Engine,
    vault: VaultId,
    frames: &[Frame],
    proofs: &[FraudProof],
    anchor: &mut SyncAnchor,
) {
    let mut discarded = Vec::new();
    drop(observe_held_progress(
        engine,
        vault,
        frames,
        proofs,
        anchor,
        &mut discarded,
    ));
    drop(save_anchor(engine.store(), &vault, anchor));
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

fn prepare_push_outbox(
    engine: &mut Engine,
    vault: VaultId,
    anchor: &SyncAnchor,
    listed_packs: &BTreeSet<String>,
) -> Result<(Outbox, Vec<Frame>, Vec<[u8; 32]>)> {
    let pack_listed =
        |hash: [u8; 32]| listed_packs.contains(&RemotePath::Pack { vault, hash }.to_name());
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
    let frauds: Vec<FraudProof> = v
        .proofs()
        .iter()
        .filter(|p| !anchor.frauds.contains(&p.proof_hash()))
        .cloned()
        .collect();
    let fraud_hashes = frauds.iter().map(FraudProof::proof_hash).collect();
    let pushed_frames = frames.clone();
    Ok((
        Outbox {
            blobs: Vec::new(),
            packs,
            frauds,
            frames,
        },
        pushed_frames,
        fraud_hashes,
    ))
}

fn plan_vault_gc(
    v: &Vault,
    vault: VaultId,
    anchor: &mut SyncAnchor,
    index: &RemoteIndex,
    packs: &[String],
    now_ms: u64,
) -> Vec<String> {
    let (Some(base), Some(base_id)) = (v.base(), v.base_checkpoint()) else {
        return Vec::new();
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
    if plan.base.is_none() || anchor.adopt_checkpoint(&base.meta.frontier).is_err() {
        return Vec::new();
    }
    let del: BTreeSet<FrameId> = plan.delete_frames.into_iter().collect();
    frames
        .iter()
        .filter(|(f, _)| del.contains(&f.id))
        .map(|(f, kind)| RemotePath::frame(vault, *kind, f.author, f.seq).to_name())
        .collect()
}
