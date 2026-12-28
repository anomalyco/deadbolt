//! 24-word disaster recovery from a blind remote (`prepare_recover` + `commit_recovered`).

use std::collections::BTreeMap;

use deadbolt_core::v2::{Frame, FrameId, FraudProof, Pack, RecoverySecret};
use deadbolt_core::{Author, DeviceId, PackSite, Vault, VaultId, recovery};
use deadbolt_engine::Engine;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{
    Area, ObjStore, Outbox, RemoteIndex, RemotePath, SyncAnchor, check_fetched,
    check_fetched_fraud, plan_push, plan_recovery_bootstrap, push, withheld,
};

use super::{
    REMOTE_CONCURRENCY, RemoteBackend, SavedRemote, describe_anomaly, remote_err, save_anchor,
    save_saved, try_map_concurrent,
};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, MobileRemoteConfig, Result};

struct RecoveredBase {
    checkpoint: FrameId,
    frontier: BTreeMap<DeviceId, (u64, FrameId)>,
    pack: Pack,
    sealed: Vec<u8>,
    site: PackSite,
}

pub(crate) struct PreparedRecovery {
    pub vault: VaultId,
    pub config: MobileRemoteConfig,
    pub anchor: SyncAnchor,
    pub all_frames: Vec<Frame>,
    pub base_tuple: Option<(FrameId, Pack, Vec<u8>, PackSite)>,
    pub proofs: Vec<FraudProof>,
}

/// Runs the network + cryptographic recovery bootstrap and root admission push
/// without holding `MobileSession`'s mutex.
pub(crate) async fn prepare_recover(
    vault: VaultId,
    words: &str,
    config: MobileRemoteConfig,
    author: Author,
) -> Result<PreparedRecovery> {
    let root = recovery::decode(words).map_err(|e| MobileError::InvalidInput {
        message: format!("invalid recovery kit: {e}"),
    })?;
    let remote = RemoteBackend::open(&config)?;
    let (frames, base, proofs) = rebuild_vault(&remote, vault, &root).await?;
    let mut v = Vault::open_as(root.recovery_id(), &root.kem_secret(), frames).map_err(|e| {
        MobileError::Corrupt {
            message: format!("remote frames do not open as this vault: {e}"),
        }
    })?;
    v.add_proofs(proofs.iter().cloned());
    if v.recovery_root() != Some(root.recovery_id()) {
        return Err(MobileError::Forbidden {
            message: "these words are not this vault's current recovery kit".into(),
        });
    }
    if let Some(b) = &base
        && !v.adopt_base(b.checkpoint, b.pack.clone(), &b.sealed)
    {
        return Err(MobileError::Corrupt {
            message: "remote checkpoint pack failed verification".into(),
        });
    }

    let me = author.id();
    let kem = author.keys().kem_public();
    let consent = author.join_consent(&vault, &root.recovery_id());
    let admitted = v.is_member(&me);
    let old: Vec<_> = v.removable_devices().filter(|d| *d != me).collect();
    let mut root_frames = Vec::new();
    v.transact(
        |w| {
            // Remove old devices first (data-fork-ejected before active) so
            // `add_signed` never mints a standalone `Rotate` omitting a
            // data-forked device before its explicit `Remove`.
            for dev in old {
                w.remove_by_root(&root, dev)?;
            }
            if !admitted {
                w.add_signed(&root.signing_key(), me, kem, consent)?;
            }
            w.root_reader_duty(&root)?;
            Ok::<_, deadbolt_core::Error>(())
        },
        |_, made| {
            root_frames.extend(made.iter().map(|f| (*f).clone()));
            Ok(())
        },
    )
    .map_err(|e| MobileError::Corrupt {
        message: e.to_string(),
    })?;

    if !root_frames.is_empty() {
        let plan = plan_push(
            &vault,
            Outbox {
                frames: root_frames,
                ..Outbox::default()
            },
        )
        .map_err(remote_err)?;
        let pushed = push(&remote, &plan).await.map_err(remote_err)?;
        if let Some(stop) = pushed.stopped {
            return Err(MobileError::Network {
                message: describe_anomaly(&stop),
            });
        }
    }

    let mut anchor = SyncAnchor::default();
    if let Some(b) = &base {
        drop(anchor.adopt_checkpoint(&b.frontier));
    }
    let mut sorted: Vec<&Frame> = v.frames().collect();
    sorted.sort_by_key(|f| {
        let h = f.header();
        (h.kind.log_kind(), h.author, h.seq)
    });
    for f in sorted {
        drop(anchor.observe(f));
    }
    for p in &proofs {
        anchor.note_fraud(p.proof_hash());
    }

    let all_frames: Vec<Frame> = v.frames().cloned().collect();
    let base_tuple = base.map(|b| (b.checkpoint, b.pack, b.sealed, b.site));
    Ok(PreparedRecovery {
        vault,
        config,
        anchor,
        all_frames,
        base_tuple,
        proofs,
    })
}

/// Commits a `PreparedRecovery` into `engine` under a short critical section.
pub(crate) fn commit_recovered(engine: &mut Engine, p: PreparedRecovery) -> Result<VaultId> {
    engine
        .available(p.vault)
        .map_err(MobileError::from_anyhow)?;
    if engine.contains_vault(&p.vault) {
        return Err(MobileError::Conflict {
            message: "this device already holds that vault".into(),
        });
    }
    save_saved(
        engine.store(),
        &p.vault,
        Some(&SavedRemote {
            remote: p.config,
            last_sync: None,
        }),
    )?;
    save_anchor(engine.store(), &p.vault, &p.anchor)?;
    engine
        .adopt_recovered(p.all_frames, p.base_tuple, p.proofs)
        .map_err(MobileError::from_anyhow)
}

async fn rebuild_vault(
    remote: &RemoteBackend,
    vault: VaultId,
    root: &RecoverySecret,
) -> Result<(Vec<Frame>, Option<RecoveredBase>, Vec<FraudProof>)> {
    let (m, d, x) = tokio::try_join!(
        async {
            remote
                .list(&area_prefix(&vault, Area::Member), None)
                .await
                .map_err(remote_err)
        },
        async {
            remote
                .list(&area_prefix(&vault, Area::Data), None)
                .await
                .map_err(remote_err)
        },
        async {
            remote
                .list(&area_prefix(&vault, Area::Fraud), None)
                .await
                .map_err(remote_err)
        },
    )?;
    let plan = plan_recovery_bootstrap(&vault, &m, &d, &x).map_err(remote_err)?;
    let index = RemoteIndex::from_names(&vault, &d);
    if let Some(hole) = plan.anomalies.first() {
        return Err(MobileError::Corrupt {
            message: describe_anomaly(hole),
        });
    }
    let empty = SyncAnchor::default();
    let fetch = |path: RemotePath| {
        let empty = &empty;
        async move {
            let bytes = remote
                .get(&path.to_name(), None)
                .await
                .map_err(remote_err)?
                .ok_or_else(|| MobileError::Corrupt {
                    message: format!("{} listed but missing", path.to_name()),
                })?;
            check_fetched(empty, &path, &bytes).map_err(|a| MobileError::Corrupt {
                message: describe_anomaly(&a),
            })
        }
    };
    let members = try_map_concurrent(plan.members.clone(), REMOTE_CONCURRENCY, &fetch).await?;
    let proofs: Vec<FraudProof> =
        try_map_concurrent(plan.frauds.clone(), REMOTE_CONCURRENCY, |path| async move {
            let bytes = remote
                .get(&path.to_name(), None)
                .await
                .map_err(remote_err)?;
            Ok(bytes.and_then(|b| check_fetched_fraud(&vault, &path, &b).ok()))
        })
        .await?
        .into_iter()
        .flatten()
        .collect();
    let open = |frames: Vec<Frame>| -> Result<Vault> {
        let mut v =
            Vault::open_as(root.recovery_id(), &root.kem_secret(), frames).map_err(|e| {
                MobileError::Corrupt {
                    message: e.to_string(),
                }
            })?;
        v.add_proofs(proofs.iter().cloned());
        Ok(v)
    };
    for path in &plan.checkpoints {
        let Ok(ckpt) = fetch(*path).await else {
            continue;
        };
        let id = ckpt.id();
        let mut probe = members.clone();
        probe.push(ckpt);
        let v = open(probe)?;
        let Some((f, payload)) = v.checkpoints().find(|(f, _)| f.id == id) else {
            continue;
        };
        let Some(key) = v.epoch_key(&f.epoch).cloned() else {
            continue;
        };
        let site = PackSite {
            vault,
            push_records: v.push_record_ids().clone(),
            author: f.author,
            seq: f.seq,
            epoch: f.epoch,
            key,
        };
        let covered = payload.frontier_map();
        let frontier: BTreeMap<_, _> = covered.iter().map(|(a, (seq, _))| (*a, *seq)).collect();
        let name = RemotePath::Pack {
            vault,
            hash: payload.pack_hash,
        }
        .to_name();
        let Some(sealed) = remote.get(&name, None).await.map_err(remote_err)? else {
            continue;
        };
        let Ok(pack) = open_sealed_pack(&sealed, vault, &|e| v.epoch_key(e).cloned()) else {
            continue;
        };
        if !v.pack_matches(&id, &pack, &sealed) {
            continue;
        }
        let tail = plan.tail(&frontier);
        if !tail.holes.is_empty() {
            continue;
        }
        let Ok(tail_frames) =
            try_map_concurrent(tail.frames.clone(), REMOTE_CONCURRENCY, &fetch).await
        else {
            continue;
        };
        let mut frames = members.clone();
        frames.extend(tail_frames);
        let mut whole = open(frames.clone())?;
        if !whole.adopt_base(id, pack.clone(), &sealed) {
            continue;
        }
        if !withheld(whole.member_clocks().values(), &index, &frontier).is_empty() {
            continue;
        }
        return Ok((
            frames,
            Some(RecoveredBase {
                checkpoint: id,
                frontier: covered,
                pack,
                sealed,
                site,
            }),
            proofs,
        ));
    }
    let tail = plan.tail(&BTreeMap::new());
    if let Some(hole) = tail.holes.first() {
        return Err(MobileError::Corrupt {
            message: describe_anomaly(hole),
        });
    }
    let tail_frames = try_map_concurrent(tail.frames.clone(), REMOTE_CONCURRENCY, fetch).await?;
    let mut frames = members;
    frames.extend(tail_frames);
    let whole = open(frames.clone())?;
    if let Some(w) = withheld(whole.member_clocks().values(), &index, &BTreeMap::new()).first() {
        return Err(MobileError::Corrupt {
            message: describe_anomaly(w),
        });
    }
    Ok((frames, None, proofs))
}
