//! `remote-sync`: one pass of the blind-store protocol for one vault.
//!
//! ```text
//! check_self_rollback      own streams moved without us? then pull only
//! plan_pull                LIST m/, d/, x/ against the anchor
//!   judge                  GET everything planned: check_fetched_as every frame,
//!                          resolve_twin each <seq>/<seq>.c pair, check_fetched_fraud
//!                          every new x/<proof_hash>
//!   apply                  frames and proofs, then judge their checkpoints
//!   adopt                  each undisputed checkpoint's frontier into the anchor;
//!                          its pack too when this device lacks the covered frames
//!   observe                every applied frame, in order
//! plan_push + push         own frames above the anchor, their packs, every proof
//! plan_gc                  delete what every member's clock covers behind the base
//! ```

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use deadbolt_core::v2::{
    FrameId, FrameKind, FraudProof, GcCheckpoint, GcFrame, LogKind, PackCommitment, plan_gc,
};
use deadbolt_core::{DeviceId, PackSite, VaultId};
use deadbolt_proto::daemon::RemoteReport;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{
    Area, ObjStore, Outbox, OwnAhead, RemoteAnomaly, RemotePath, SyncAnchor, check_self_rollback,
    own_frames_ahead, plan_pull, plan_push, push, withheld,
};

use deadbolt_client::telemetry::Stage;
use tracing::{info, warn};

use super::{
    Daemon, REMOTE_CONCURRENCY, Remote, TargetKey, ensure_remote_unchanged, load, load_anchor,
    save, save_anchor, target, try_map_concurrent,
};
use crate::config::now;
use crate::daemon::short_id;

/// The kinds in an anomaly list, comma separated, ready for a log line: the
/// descriptions themselves can name an object's path.
fn anomaly_kinds(anomalies: &[RemoteAnomaly]) -> String {
    anomalies
        .iter()
        .map(RemoteAnomaly::kind)
        .collect::<Vec<_>>()
        .join(",")
}

/// One line for a person about what the store did.
pub(super) fn describe(anomaly: &RemoteAnomaly) -> String {
    match anomaly {
        RemoteAnomaly::RemoteRegressed { log, author, expected_seq, .. } => {
            format!("the store lost or swapped {author}'s {log:?} frame {expected_seq}: it was rolled back or wiped")
        }
        RemoteAnomaly::Withheld { author, required_seq, .. } => {
            format!("the store withholds {author}'s data frame {required_seq}")
        }
        RemoteAnomaly::StreamHole { log, author, missing_seq, .. } => {
            format!("{author}'s {log:?} stream skips frame {missing_seq}")
        }
        RemoteAnomaly::StreamGap { log, author, observed_seq, .. } => {
            format!("{author}'s {log:?} frame {observed_seq} skips frames the store never showed")
        }
        RemoteAnomaly::ChainBroken { log, author, seq, .. } => {
            format!("{author}'s {log:?} frame {seq} does not follow the one before it")
        }
        RemoteAnomaly::FraudWiped { .. } => "the store deleted a fraud proof".into(),
        RemoteAnomaly::Mismatched { name, reason } => format!("{name}: {reason}"),
        RemoteAnomaly::SelfRollback(_) => {
            "this device's own stream moved on the store without it (restored from a backup, or its keys are in use elsewhere): not pushing".into()
        }
    }
}

impl Daemon {
    /// Pulls from and pushes to `vault`'s remote, then collects behind its
    /// base checkpoint, and persists the anchor.
    pub(crate) async fn remote_sync(&self, vault: VaultId) -> Result<RemoteReport> {
        let lock = self.remote_lock(vault);
        let _guard = lock.lock().await;
        let (saved, mut anchor, me, epoch, expected) = self.with(|s| {
            let saved = load(s, &vault)?.ok_or_else(|| {
                anyhow::anyhow!("no remote for this vault: run `deadbolt remote set`")
            })?;
            let expected = target(&vault, &saved);
            Ok((saved, load_anchor(s, &vault)?, s.id, s.epoch, expected))
        })?;
        let store = Remote::open(&saved.remote)?;
        let report = self
            .sync_with_guard(&store, vault, me, &mut anchor, Some((epoch, &expected)))
            .await;
        self.with(|s| {
            ensure_remote_unchanged(s, &vault, epoch, &expected)?;
            // Whatever was accepted stays accepted, even when a step failed.
            save_anchor(s, &vault, &anchor)?;
            if report.is_ok()
                && let Some(mut saved) = load(s, &vault)?
            {
                saved.last_sync = Some(now());
                save(s, &vault, Some(&saved))?;
            }
            Ok(())
        })?;
        report
    }

    #[cfg(test)]
    pub(in crate::daemon) async fn sync_with<S: ObjStore + Sync>(
        &self,
        store: &S,
        vault: VaultId,
        me: DeviceId,
        anchor: &mut SyncAnchor,
    ) -> Result<RemoteReport> {
        self.sync_with_guard(store, vault, me, anchor, None).await
    }

    fn with_remote_guard<T>(
        &self,
        vault: &VaultId,
        guard: Option<(u64, &TargetKey)>,
        f: impl FnOnce(&mut super::Session) -> Result<T>,
    ) -> Result<T> {
        self.with(|s| {
            if let Some((epoch, expected)) = guard {
                ensure_remote_unchanged(s, vault, epoch, expected)?;
            }
            f(s)
        })
    }

    pub(super) async fn sync_with_guard<S: ObjStore + Sync>(
        &self,
        store: &S,
        vault: VaultId,
        me: DeviceId,
        anchor: &mut SyncAnchor,
        guard: Option<(u64, &TargetKey)>,
    ) -> Result<RemoteReport> {
        let mut report = RemoteReport {
            vault: vault.to_string(),
            ..RemoteReport::default()
        };
        let own: BTreeMap<(LogKind, u64), FrameId> =
            self.with_remote_guard(&vault, guard, |s| {
                let v = s.held_vault(&vault)?;
                Ok(v.frames()
                    .filter(|f| f.header().author == me)
                    .map(|f| ((f.header().kind.log_kind(), f.header().seq), f.id()))
                    .collect())
            })?;
        let mut anomalies = Vec::new();
        let mut rolled_back = false;
        // The pull: what the store had that this device lacked. Its span ends
        // on every path, an early return with ? included.
        let mut pull = Stage::new("daemon.remote.pull");
        for anomaly in check_self_rollback(store, &vault, &me, anchor).await? {
            // Own frames above the acknowledged tip that are this replica's
            // (a lost acknowledgement, or a peer pushing them on our behalf)
            // only advance the anchor in the pull below.
            if let RemoteAnomaly::SelfRollback(r) = &anomaly
                && r.conflicting.is_none()
            {
                match own_frames_ahead(store, anchor, &me, &own, &r.remote_ahead).await? {
                    OwnAhead::Ours => continue,
                    // A name that doesn't even hold a valid signed frame is a
                    // torn upload (a WebDAV PUT cut short), not this replica's
                    // history: judge it as the mismatch it is, rather than
                    // halting every sync as a self-rollback.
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
        let mut plan = plan_pull(store, &vault, anchor, None).await?;
        anomalies.extend(plan.anomalies.iter().cloned());
        let paths: Vec<RemotePath> = plan.fetch.iter().chain(&plan.verify).copied().collect();
        let fetched: BTreeMap<RemotePath, Vec<u8>> =
            try_map_concurrent(paths, REMOTE_CONCURRENCY, |path| async move {
                let bytes = store.get(&path.to_name(), None).await?;
                Ok::<_, deadbolt_remote::RemoteError>((path, bytes))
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
        // The judge sees the fetched frames too, and can call a store's roll
        // back by what it holds: never publish on top of one.
        rolled_back |= judged
            .anomalies
            .iter()
            .any(|a| matches!(a, RemoteAnomaly::SelfRollback(_)));
        for anomaly in &judged.anomalies {
            // A torn own frame was already reported by `own_frames_ahead`.
            if !anomalies.contains(anomaly) {
                anomalies.push(anomaly.clone());
            }
        }
        let (frames, proofs) = (&judged.frames, &judged.proofs);
        report.proofs = proofs.len();

        let checkpoints: Vec<FrameId> = frames
            .iter()
            .filter(|f| f.header().kind == FrameKind::Checkpoint)
            .map(|f| f.id())
            .collect();
        let before = frames.len();
        let applied = self.with_remote_guard(&vault, guard, |s| {
            let n = if rolled_back {
                s.ingest_fetched(vault, frames.clone(), proofs.clone())?
            } else {
                s.apply_fetched(vault, frames.clone(), proofs.clone())?
            };
            s.save_proofs(&vault)?;
            if !rolled_back {
                s.judge_checkpoints(vault)?;
            }
            self.refresh(s);
            Ok(n)
        })?;
        report.pulled = applied.min(before);
        pull.set("fetched", fetched.len())
            .set("applied", report.pulled)
            .set("proofs", report.proofs)
            .set("anomalies", anomalies.len());
        if anomalies.is_empty() {
            pull.ok();
            info!(
                fetched = fetched.len(),
                pulled = report.pulled,
                proofs = report.proofs,
                "remote pull"
            );
        } else {
            pull.fail("anomaly");
            warn!(
                fetched = fetched.len(),
                pulled = report.pulled,
                proofs = report.proofs,
                kinds = %anomaly_kinds(&anomalies),
                "remote pull found anomalies"
            );
        }

        // Checkpoints: adopt each undisputed frontier, and the pack when the
        // covered frames are gone from this device and the store. Skip while
        // rolled back because `judge_checkpoints` was suppressed.
        for id in if rolled_back { Vec::new() } else { checkpoints } {
            let found = self.with_remote_guard(&vault, guard, |s| {
                let v = s.held_vault(&vault)?;
                let Some((f, payload)) = v.checkpoints().find(|(f, _)| f.id == id) else {
                    return Ok(None);
                };
                let frontier = payload.frontier_map();
                if v.is_disputed(&id) || v.contradicts(&frontier) {
                    return Ok(None);
                }
                let needs_pack = !v.holds_frontier(&frontier);
                let site = PackSite {
                    vault,
                    push_records: v.push_record_ids().clone(),
                    author: f.author,
                    seq: f.seq,
                    epoch: f.epoch,
                    key: v.epoch_key(&f.epoch).cloned().ok_or_else(|| {
                        anyhow::anyhow!(
                            "no key for vault {} epoch {}: this device never received that epoch's key, so it cannot read the checkpoint's pack",
                            short_id(vault),
                            f.epoch
                        )
                    })?,
                };
                let collected =
                    !needs_pack || collected_behind(v, &plan.index, anchor, f, payload, me);
                Ok(Some((
                    frontier.clone(),
                    payload.pack_hash,
                    needs_pack,
                    collected,
                    site,
                )))
            })?;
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
                let Some(sealed) = store.get(&name, None).await? else {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a checkpoint's pack is missing",
                    });
                    continue;
                };
                let adopted = self.with_remote_guard(&vault, guard, |s| {
                    let v = s.held_vault(&vault)?;
                    let pack =
                        crate::disk::open_pack(&sealed, vault, &|e| v.epoch_key(e).cloned())?;
                    if !v.verify_base(&id, &pack, &sealed) {
                        return Ok(false);
                    }
                    s.adopt_pack(vault, id, pack, &sealed, &site)?;
                    Ok(true)
                })?;
                if !adopted {
                    anomalies.push(RemoteAnomaly::Mismatched {
                        name,
                        reason: "a pack its checkpoint does not commit to",
                    });
                    continue;
                }
            }
            match anchor.adopt_checkpoint(&frontier) {
                Ok(()) => report.checkpoints += 1,
                Err(anomaly) => anomalies.push(anomaly),
            }
        }
        // Only what the vault took: a frame it refused (its signer not yet
        // admitted, say) must be fetched again once it can be.
        let held: BTreeSet<FrameId> = self.with_remote_guard(&vault, guard, |s| {
            let v = s.held_vault(&vault)?;
            Ok(frames
                .iter()
                .map(|f| f.id())
                .filter(|id| v.frame(id).is_some())
                .collect())
        })?;
        for frame in frames.iter().filter(|f| held.contains(&f.id())) {
            if let Err(anomaly) = anchor.observe(frame) {
                anomalies.push(anomaly);
            }
        }
        for proof in proofs {
            anchor.note_fraud(proof.proof_hash());
        }
        anomalies.extend(plan.confirm_deferred(anchor));
        anomalies.extend(judged.confirm_deferred(anchor));

        if !rolled_back {
            let mut push = Stage::new("daemon.remote.push");
            self.publish(store, vault, anchor, &mut report, &mut anomalies, guard)
                .await?;
            push.set("pushed", report.pushed)
                .set("checkpoints", report.checkpoints)
                .set("anomalies", anomalies.len());
            if anomalies.is_empty() {
                push.ok();
            } else {
                push.fail("anomaly");
            }
            info!(
                pushed = report.pushed,
                checkpoints = report.checkpoints,
                "remote push"
            );
            // What the store holds now, the push included.
            let names: Vec<String> = store
                .list(&area_prefix(&vault, Area::Data), None)
                .await?
                .into_iter()
                .filter(|name| !missing.contains(name))
                .collect();
            let index = deadbolt_remote::RemoteIndex::from_names(&vault, &names);
            anomalies.extend(self.with_remote_guard(&vault, guard, |s| {
                let clocks = s.held_vault(&vault)?.member_clocks();
                Ok(withheld(clocks.values(), &index, &anchor.compacted))
            })?);
            let mut gc = Stage::new("daemon.remote.gc");
            report.collected = self.collect(store, vault, anchor, &index, guard).await?;
            drop(
                deadbolt_remote::approve::gc_expired(
                    store,
                    vault,
                    now().saturating_mul(1000),
                    deadbolt_remote::approve::DEFAULT_GC_TTL_MS,
                )
                .await,
            );
            gc.set("collected", report.collected)
                .set("objects", names.len());
            gc.ok();
            info!(
                collected = report.collected,
                objects = names.len(),
                "remote gc"
            );
        }
        if anomalies.is_empty() {
            info!(
                pulled = report.pulled,
                pushed = report.pushed,
                collected = report.collected,
                "remote sync finished"
            );
        } else {
            warn!(
                pulled = report.pulled,
                pushed = report.pushed,
                collected = report.collected,
                kinds = %anomaly_kinds(&anomalies),
                "remote sync finished with anomalies"
            );
        }
        report.anomalies = anomalies.iter().map(describe).collect();
        Ok(report)
    }

    /// Pushes every frame the store hasn't shown above its anchored tip
    /// (this device's, and any other member's it holds: the root's genesis,
    /// a peer that never reaches the store), never one behind a collected
    /// checkpoint, plus the local pack a pushed checkpoint commits to and
    /// every fraud proof the store lacks.
    async fn publish<S: ObjStore + Sync>(
        &self,
        store: &S,
        vault: VaultId,
        anchor: &mut SyncAnchor,
        report: &mut deadbolt_proto::daemon::RemoteReport,
        anomalies: &mut Vec<RemoteAnomaly>,
        guard: Option<(u64, &TargetKey)>,
    ) -> Result<()> {
        let listed: BTreeSet<String> = store
            .list(&area_prefix(&vault, Area::Pack), None)
            .await?
            .into_iter()
            .collect();
        let pack_listed =
            |hash: [u8; 32]| listed.contains(&RemotePath::Pack { vault, hash }.to_name());
        // A base the store lacks the pack of (a fresh store, a recovered
        // vault whose pack this device re-sealed): the frames it covers are
        // gone from here, so cover them with a checkpoint of this device's
        // own, whose pack it holds byte for byte.
        self.with_remote_guard(&vault, guard, |s| {
            let v = s.held_vault(&vault)?;
            let Some(base) = base_pack_hash(v) else {
                return Ok(());
            };
            let local = s
                .store
                .load_pack(vault)?
                .map(|b| PackCommitment::of(&b).hash);
            if !pack_listed(base) && local != Some(base) && v.is_member(&s.id) {
                s.checkpoint(vault)?;
            }
            Ok(())
        })?;
        let outbox = self.with_remote_guard(&vault, guard, |s| {
            let v = s.held_vault(&vault)?;
            let local = s.store.load_pack(vault)?;
            let local_hash = local.as_ref().map(|b| PackCommitment::of(b).hash);
            // This device's own older checkpoints its base covers, whose packs
            // are gone: the base stands in for them, so they aren't pushed.
            let base_me = v
                .base_checkpoint()
                .and_then(|id| v.checkpoints().find(|(f, _)| f.id == id))
                .and_then(|(_, p)| p.frontier_map().get(&s.id).map(|(seq, _)| *seq));
            let superseded: BTreeSet<FrameId> = v
                .checkpoints()
                .filter(|(f, p)| {
                    f.author == s.id
                        && Some(p.pack_hash) != local_hash
                        && !pack_listed(p.pack_hash)
                        && base_me.is_some_and(|seq| f.seq <= seq)
                })
                .map(|(f, _)| f.id)
                .collect();
            let frames: Vec<_> = v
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
            // The pack of every checkpoint pushed, and the base's if the
            // store lacks it.
            let mut wanted: BTreeSet<[u8; 32]> = v
                .checkpoints()
                .filter(|(f, _)| frames.iter().any(|x| x.id() == f.id))
                .map(|(_, p)| p.pack_hash)
                .collect();
            wanted.extend(base_pack_hash(v).filter(|h| !pack_listed(*h)));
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
            Ok(Outbox {
                blobs: Vec::new(),
                packs,
                frauds,
                frames,
            })
        })?;
        let frames = outbox.frames.clone();
        let frauds: Vec<[u8; 32]> = outbox.frauds.iter().map(FraudProof::proof_hash).collect();
        let plan = plan_push(&vault, outbox)?;
        let pushed = push(store, &plan).await?;
        report.pushed = pushed.created + pushed.repaired;
        if let Some(stop) = pushed.stopped {
            anomalies.push(stop);
            return Ok(());
        }
        let mut frames = frames;
        frames.sort_by_key(|f| {
            let h = f.header();
            (h.kind.log_kind(), h.author, h.seq)
        });
        for frame in &frames {
            if let Err(anomaly) = anchor.observe(frame) {
                anomalies.push(anomaly);
            }
        }
        for hash in frauds {
            anchor.note_fraud(hash);
        }
        Ok(())
    }

    /// Deletes the store's data frames behind the base checkpoint once
    /// every current member's clock covers it (`plan_gc`). Only the base's
    /// own checkpoint can be the GC base: counted, undisputed, and with its
    /// pack on the store, so whoever recovers later can fold from it.
    async fn collect<S: ObjStore + Sync>(
        &self,
        store: &S,
        vault: VaultId,
        anchor: &mut SyncAnchor,
        index: &deadbolt_remote::RemoteIndex,
        guard: Option<(u64, &TargetKey)>,
    ) -> Result<usize> {
        let now_ms = now().saturating_mul(1000);
        let packs = store.list(&area_prefix(&vault, Area::Pack), None).await?;
        let gc = self.with_remote_guard(&vault, guard, |s| {
            let v = s.held_vault(&vault)?;
            let (Some(base), Some(base_id)) = (v.base(), v.base_checkpoint()) else {
                return Ok(None);
            };
            let stored =
                |hash: [u8; 32]| packs.contains(&RemotePath::Pack { vault, hash }.to_name());
            let checkpoints: Vec<GcCheckpoint> = v
                .checkpoints()
                .filter(|(f, p)| f.id == base_id && !v.is_disputed(&f.id) && stored(p.pack_hash))
                .filter(|(_, p)| p.frontier_map() == base.meta.frontier)
                .map(|(f, _)| GcCheckpoint {
                    id: f.id,
                    author: f.author,
                    seq: f.seq,
                    // No grace: only full coverage collects.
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
                return Ok(None);
            }
            let delete: BTreeSet<FrameId> = plan.delete_frames.into_iter().collect();
            let names: Vec<String> = frames
                .iter()
                .filter(|(f, _)| delete.contains(&f.id))
                .map(|(f, kind)| RemotePath::frame(vault, *kind, f.author, f.seq).to_name())
                .collect();
            Ok(Some((base.meta.frontier.clone(), names)))
        })?;
        let Some((frontier, names)) = gc else {
            return Ok(0);
        };
        // Adopt first: once deleted, their absence must be no alarm.
        if anchor.adopt_checkpoint(&frontier).is_err() {
            return Ok(0);
        }
        // And persist it before the first delete: a crash mid-GC must never
        // leave an anchor that still calls the collected frames a rollback.
        self.with_remote_guard(&vault, guard, |s| save_anchor(s, &vault, anchor))?;
        let count = names.len();
        try_map_concurrent(names, REMOTE_CONCURRENCY, |name| async move {
            store.delete(&name).await
        })
        .await?;
        Ok(count)
    }
}

pub(super) use deadbolt_remote::collected_behind;

/// The pack hash of the checkpoint `v`'s base belongs to.
fn base_pack_hash(v: &deadbolt_core::Vault) -> Option<[u8; 32]> {
    let id = v.base_checkpoint()?;
    v.checkpoints()
        .find(|(f, _)| f.id == id)
        .map(|(_, p)| p.pack_hash)
}

#[cfg(test)]
mod own_ahead_tests {
    use deadbolt_remote::SyncAnchor;

    use super::super::store::tests::faulty;
    use super::super::tests::{device, login, webdav};
    use crate::protocol::{Command, Reply};

    /// A torn object under this device's own frame name (a WebDAV PUT cut
    /// short) is a broken object, not its own history moving without it: it is
    /// reported as a mismatch, so the store can be repaired and nobody is told
    /// their keys are in use elsewhere.
    #[tokio::test]
    async fn a_torn_own_frame_reads_as_a_mismatch_not_a_self_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let a = device(dir.path(), 91).await;
        let (vault, _) = a.with(|s| s.create_vault_with_kit("personal")).unwrap();
        login(&a, vault, 0);
        let set = Command::RemoteSet {
            vault: None,
            remote: webdav("torn-own-frame"),
        };
        a.remote_command(set).await.unwrap();
        let Reply::RemoteSynced { report } = a
            .remote_command(Command::RemoteSync { vault: None })
            .await
            .unwrap()
        else {
            panic!("not a sync report");
        };
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);

        // A crash lost the anchor after the push, so every own frame is above
        // it, and one of them was stored torn.
        a.with(|s| super::save_anchor(s, &vault, &SyncAnchor::default()))
            .unwrap();
        let store = faulty("torn-own-frame");
        let names = store.inner().snapshot().names();
        for name in names.iter().filter(|name| name.contains("/d/")) {
            let whole = store.inner().peek(name).unwrap();
            store.inner().plant(name, &whole[..150]);
        }

        let Reply::RemoteSynced { report } = a
            .remote_command(Command::RemoteSync { vault: None })
            .await
            .unwrap()
        else {
            panic!("not a sync report");
        };
        assert!(
            !report
                .anomalies
                .iter()
                .any(|line| line.contains("moved on the store without it")),
            "a torn upload is not a self-rollback: {:?}",
            report.anomalies
        );
        assert!(
            report
                .anomalies
                .iter()
                .any(|line| line.contains("does not verify as a frame")),
            "{:?}",
            report.anomalies
        );
    }

    /// A torn own frame earlier in the store's list must not stop the check:
    /// a valid frame this replica never wrote after it is still a stream that
    /// moved on without it (the keys in use elsewhere), not a broken object.
    /// The caller reports that as a self-rollback, so returning at the first
    /// mismatch would hide a rollback behind a bad upload.
    #[tokio::test]
    async fn a_torn_frame_before_a_foreign_one_is_still_a_foreign_stream() {
        use std::collections::BTreeMap;

        use deadbolt_core::v2::{DeviceKeys, Frame, FrameId, LogKind, RecoverySecret};
        use deadbolt_core::{Author, Vault};
        use deadbolt_remote::{FaultyObjStore, ObjStore, RemotePath};

        use deadbolt_remote::{OwnAhead, own_frames_ahead};

        let author = Author::new(DeviceKeys::from_seed(&[7; 32]), 1);
        let (mut vault, frames) = Vault::create(
            &RecoverySecret::from_bytes([3; 32]),
            &author,
            "personal",
            "laptop",
        )
        .unwrap();
        let mut written: Vec<Frame> = Vec::new();
        vault
            .transact(
                |v| v.rename(&author, "renamed").map(drop),
                |_, made| {
                    written.extend(made.iter().map(|f| (*f).clone()));
                    Ok(())
                },
            )
            .unwrap();
        let me = author.id();
        let mine: Vec<Frame> = frames
            .iter()
            .chain(&written)
            .filter(|f| f.header().author == me && f.header().kind.log_kind() == LogKind::Data)
            .cloned()
            .collect();
        assert!(mine.len() >= 2, "the device writes its own data frames");
        let paths: Vec<RemotePath> = mine
            .iter()
            .map(|f| RemotePath::Frame {
                vault: vault.id(),
                kind: f.header().kind,
                author: me,
                seq: f.header().seq,
            })
            .collect();

        let store = FaultyObjStore::new();
        for (frame, path) in mine.iter().zip(&paths) {
            store
                .put(&path.to_name(), &frame.encode(), false)
                .await
                .unwrap();
        }
        // A PUT cut short under the earlier frame's name.
        store
            .inner()
            .plant(&paths[0].to_name(), &mine[0].encode()[..64]);

        let seq = |i: usize| (LogKind::Data, mine[i].header().seq);
        let foreign = BTreeMap::from([(seq(0), mine[0].id()), (seq(1), frames[0].id())]);
        assert_ne!(frames[0].id(), mine[1].id());
        assert!(
            matches!(
                own_frames_ahead(&store, &SyncAnchor::default(), &me, &foreign, &paths)
                    .await
                    .unwrap(),
                OwnAhead::Foreign
            ),
            "a valid frame this replica never wrote is a rollback, not a torn upload"
        );

        // The same torn frame with the replica's own frame after it is only
        // torn: nothing on the store moved without it.
        let own_frames: BTreeMap<(LogKind, u64), FrameId> =
            BTreeMap::from([(seq(0), mine[0].id()), (seq(1), mine[1].id())]);
        assert!(matches!(
            own_frames_ahead(&store, &SyncAnchor::default(), &me, &own_frames, &paths)
                .await
                .unwrap(),
            OwnAhead::Torn(_)
        ));
    }
}
