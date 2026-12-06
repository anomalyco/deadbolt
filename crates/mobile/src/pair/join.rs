use std::future::Future;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_core::v2::{
    DeviceKeys, EpochGraph, EpochKeyring, Frame, FrameId, FrameKind, FraudProof, MemberOp,
    sign_join_consent,
};
use deadbolt_core::{DeviceId, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::{ByteRange, ObjStore, PutOutcome, SyncAnchor};

use super::{
    INVITE_VERSION, JOIN_TAG, MAX_JOINER_EXCHANGE_SECS, MAX_OFFER_BYTES, MAX_WELCOME_BYTES,
    OFFER_TAG, PairJoin, PairOffer, PairTransport, PairWelcome, QrInvite, WELCOME_TAG,
    cleanup_joiner_objects, open_envelope, seal_envelope, verify_offer_lineage,
};
use crate::remote::{RemoteBackend, SavedRemote, remote_err, save_anchor, save_saved};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, MobilePairPreview, Result};

#[cfg(test)]
static POST_VERIFY_PAUSE_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn set_post_verify_pause_ms_for_test(ms: u64) {
    POST_VERIFY_PAUSE_MS.store(ms, Ordering::SeqCst);
}

async fn within_deadline<T>(deadline: Instant, fut: impl Future<Output = Result<T>>) -> Result<T> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(MobileError::Expired {
            message: "pairing exchange timed out or QR code expired".into(),
        });
    }
    tokio::time::timeout(rem, fut)
        .await
        .map_err(|_| MobileError::Expired {
            message: "pairing exchange timed out or QR code expired".into(),
        })?
}

fn live_now(started: Instant, base_now_unix: u64) -> u64 {
    base_now_unix.saturating_add(started.elapsed().as_secs())
}

async fn fetch_verified_offer(
    store: &impl ObjStore,
    invite: &QrInvite,
    started: Instant,
    base_now_unix: u64,
    deadline: Instant,
) -> Result<(PairOffer, DeviceId)> {
    invite.check_live(live_now(started, base_now_unix))?;
    let bytes = within_deadline(deadline, async {
        store
            .get(
                &invite.offer_path(),
                Some(ByteRange::new(0, MAX_OFFER_BYTES)),
            )
            .await
            .map_err(remote_err)
    })
    .await?
    .ok_or_else(|| MobileError::NotFound {
        message: "pairing invite not found or already completed".into(),
    })?;
    let now_after = live_now(started, base_now_unix);
    if Instant::now() >= deadline {
        return Err(MobileError::Expired {
            message: "pairing exchange timed out or QR code expired".into(),
        });
    }
    invite.check_live(now_after)?;
    let offer: PairOffer = open_envelope(OFFER_TAG, invite, &bytes)?;
    let inviter = verify_offer_lineage(invite, &offer, now_after)?;
    Ok((offer, inviter))
}

/// Inspects a `dbjoin1:` QR invite, verifying TTL, AEAD authenticity, and the
/// inviter's membership lineage back to the `class = 0` recovery root without
/// writing anything to disk or transmitting this device's keys.
pub async fn inspect_invite(qr_payload: &str, now_unix: u64) -> Result<MobilePairPreview> {
    let started = Instant::now();
    let invite = QrInvite::decode(qr_payload)?;
    invite.check_live(now_unix)?;
    let ttl_budget = invite
        .expires_unix
        .saturating_sub(now_unix)
        .clamp(1, MAX_JOINER_EXCHANGE_SECS);
    let deadline = started + Duration::from_secs(ttl_budget);
    let store = invite.transport.open_store()?;
    let (offer, inviter) =
        fetch_verified_offer(&store, &invite, started, now_unix, deadline).await?;
    let inviter_name = sanitize_untrusted_text(&offer.inviter_name, 64);
    Ok(MobilePairPreview {
        vault_id: invite.vault.to_string(),
        vault_name: offer.vault_name,
        inviter_device_id: inviter.to_string(),
        inviter_name: if inviter_name.is_empty() {
            inviter.to_string()[..8].to_string()
        } else {
            inviter_name
        },
        fingerprint: invite.fingerprint(),
        expires_unix: invite.expires_unix.min(offer.expires_unix),
        is_lan_transport: invite.transport.is_lan(),
    })
}

/// Completes a `dbjoin1:` QR join: verifies inviter lineage, enters a pre-PUT
/// cleanup guard before posting single-use `PairJoin` (`create_only = true`),
/// awaits `PairWelcome` under one absolute wall-clock deadline, verifies that
/// `offer.inviter` explicitly authored an authorized `MemberOp::Add(self)` with
/// exact `(D_sign, D_kem, D_net)`, rechecks expiry right before persisting, and
/// cleans up mailbox objects on every non-`AlreadyExists` exit path.
pub async fn accept_invite(
    engine: &mut Engine,
    qr_payload: &str,
    now_unix: u64,
) -> Result<VaultId> {
    let started = Instant::now();
    let invite = QrInvite::decode(qr_payload)?;
    invite.check_live(now_unix)?;
    engine
        .available(invite.vault)
        .map_err(MobileError::from_anyhow)?;
    if engine.contains_vault(&invite.vault) {
        return Err(MobileError::Conflict {
            message: "this device already holds that vault".into(),
        });
    }

    let store = invite.transport.open_store()?;
    let initial_budget = invite
        .expires_unix
        .saturating_sub(now_unix)
        .clamp(1, MAX_JOINER_EXCHANGE_SECS);
    let initial_deadline = started + Duration::from_secs(initial_budget);
    let (offer, inviter) =
        fetch_verified_offer(&store, &invite, started, now_unix, initial_deadline).await?;

    let effective_exp = invite.expires_unix.min(offer.expires_unix);
    let deadline = initial_deadline.min(
        started
            + Duration::from_secs(
                effective_exp
                    .saturating_sub(now_unix)
                    .clamp(1, MAX_JOINER_EXCHANGE_SECS),
            ),
    );
    if live_now(started, now_unix) >= effective_exp || Instant::now() >= deadline {
        return Err(MobileError::Expired {
            message: "pairing invite expired before join could be submitted".into(),
        });
    }

    let keys = engine.keys();
    let consent = sign_join_consent(&keys, &invite.vault, &inviter);
    let join = PairJoin {
        v: INVITE_VERSION,
        device: keys.device_id().to_string(),
        device_name: engine.meta.device_name.clone(),
        kem: deadbolt_core::hex(keys.kem_public().as_bytes()),
        net: deadbolt_core::hex(keys.net_public().as_bytes()),
        consent: deadbolt_core::hex(consent.consent.as_bytes()),
        net_proof: deadbolt_core::hex(consent.net_proof.as_bytes()),
    };
    let sealed_join = seal_envelope(JOIN_TAG, &invite, &join)?;

    // R2 Finding #8: Enter cleanup guard BEFORE attempting the `.j` PUT so
    // ambiguous failures (timeouts / dropped responses after server stored `.j`)
    // are cleaned up, while preserving single-use burn on explicit `AlreadyExists`.
    let mut join_already_existed = false;
    let outcome: Result<VaultId> = async {
        match within_deadline(deadline, async {
            store
                .put(&invite.join_path(), &sealed_join, true)
                .await
                .map_err(remote_err)
        })
        .await?
        {
            PutOutcome::Created => {}
            PutOutcome::AlreadyExists => {
                join_already_existed = true;
                return Err(MobileError::Conflict {
                    message:
                        "this pairing QR code was already used; run `deadbolt pair --qr` again"
                            .into(),
                });
            }
        }
        complete_welcome_after_join(
            engine,
            &store,
            &invite,
            &offer,
            inviter,
            &keys,
            started,
            now_unix,
            effective_exp,
            deadline,
        )
        .await
    }
    .await;

    if !join_already_existed {
        cleanup_joiner_objects(&store, &invite).await;
    }
    outcome
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper running under accept_invite's pre-PUT cleanup scope"
)]
async fn complete_welcome_after_join(
    engine: &mut Engine,
    store: &RemoteBackend,
    invite: &QrInvite,
    offer: &PairOffer,
    inviter: DeviceId,
    keys: &DeviceKeys,
    started: Instant,
    base_now_unix: u64,
    effective_exp: u64,
    deadline: Instant,
) -> Result<VaultId> {
    let welcome_bytes = loop {
        if live_now(started, base_now_unix) >= effective_exp || Instant::now() >= deadline {
            return Err(MobileError::Expired {
                message: "timed out waiting for inviter welcome".into(),
            });
        }
        if let Some(bytes) = within_deadline(deadline, async {
            store
                .get(
                    &invite.welcome_path(),
                    Some(ByteRange::new(0, MAX_WELCOME_BYTES)),
                )
                .await
                .map_err(remote_err)
        })
        .await?
        {
            break bytes;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || live_now(started, base_now_unix) >= effective_exp {
            return Err(MobileError::Expired {
                message: "timed out waiting for inviter welcome".into(),
            });
        }
        tokio::time::sleep(rem.min(Duration::from_millis(150))).await;
    };

    if live_now(started, base_now_unix) >= effective_exp || Instant::now() >= deadline {
        return Err(MobileError::Expired {
            message: "pairing invite expired before welcome could be verified".into(),
        });
    }

    let welcome: PairWelcome = open_envelope(WELCOME_TAG, invite, &welcome_bytes)?;
    if welcome.v != INVITE_VERSION
        || welcome.vault != invite.vault.to_string()
        || welcome.inviter != inviter.to_string()
    {
        return Err(MobileError::Forbidden {
            message: "welcome envelope does not match offered vault or inviter".into(),
        });
    }

    let mut frames = Vec::with_capacity(welcome.frames.len());
    for raw in &welcome.frames {
        frames.push(Frame::decode(raw).map_err(|e| MobileError::Corrupt {
            message: format!("invalid frame in welcome: {e}"),
        })?);
    }
    let mut proofs = Vec::with_capacity(welcome.proofs.len());
    for raw in &welcome.proofs {
        proofs.push(FraudProof::decode(raw).map_err(|e| MobileError::Corrupt {
            message: format!("invalid fraud proof in welcome: {e}"),
        })?);
    }

    let mut vault = Vault::open(keys, frames).map_err(|e| MobileError::Forbidden {
        message: format!("welcome vault failed verification: {e}"),
    })?;
    vault.add_proofs(proofs.iter().cloned());
    if vault.id() != invite.vault
        || vault.recovery_root().is_none()
        || !vault.is_member(&keys.device_id())
        || !vault.is_member(&inviter)
    {
        return Err(MobileError::Forbidden {
            message: "welcome does not admit this device under a valid inviter lineage".into(),
        });
    }

    let mem = vault.membership();
    let exact_inviter_add = vault.frames().any(|f| {
        f.header().kind == FrameKind::Member
            && f.header().vault == invite.vault
            && f.header().author == inviter
            && mem.authorized_frames.contains(&f.id())
            && matches!(
                f.member_body().and_then(|b| b.op.as_ref()),
                Some(MemberOp::Add {
                    device,
                    kem,
                    consent,
                    ..
                }) if *device == keys.device_id()
                    && *kem == keys.kem_public()
                    && consent.net == keys.net_public()
            )
    });
    if !exact_inviter_add
        || mem.kem_keys.get(&keys.device_id()) != Some(&keys.kem_public())
        || mem.nets.get(&keys.device_id()) != Some(&keys.net_public())
    {
        return Err(MobileError::Forbidden {
            message: "welcome lacks an authorized Add(self) frame from the expected inviter".into(),
        });
    }

    let graph = EpochGraph::build(vault.id(), vault.frames(), vault.membership());
    let mut keyring = EpochKeyring::new();
    let kr_report = graph.unlock(&keys.device_id(), keys.kem_key(), &mut keyring);
    if keyring.is_empty() || !kr_report.bad_epochs().is_empty() {
        return Err(MobileError::Forbidden {
            message: "welcome did not wrap readable epoch keys to this device".into(),
        });
    }

    let verified_base = match &welcome.base_pack {
        Some((ckpt_hex, sealed)) => {
            let ckpt_bytes: [u8; 32] =
                deadbolt_engine::unhex(ckpt_hex).map_err(|_| MobileError::Corrupt {
                    message: "invalid base checkpoint id in welcome".into(),
                })?;
            let ckpt_id = FrameId::from_bytes(ckpt_bytes);
            let pack = open_sealed_pack(sealed, invite.vault, &|e| vault.epoch_key(e).cloned())?;
            if !vault.adopt_base(ckpt_id, pack.clone(), sealed) {
                return Err(MobileError::Forbidden {
                    message: "welcome base pack does not match an undisputed checkpoint".into(),
                });
            }
            let (f, _) = vault
                .checkpoints()
                .find(|(f, _)| f.id == ckpt_id)
                .ok_or_else(|| MobileError::Corrupt {
                    message: "missing checkpoint header for base pack".into(),
                })?;
            let key = vault
                .epoch_key(&f.epoch)
                .cloned()
                .ok_or_else(|| MobileError::Corrupt {
                    message: "missing epoch key for base pack".into(),
                })?;
            let site = deadbolt_core::PackSite {
                vault: invite.vault,
                author: f.author,
                seq: f.seq,
                epoch: f.epoch,
                key,
            };
            Some((pack, sealed.clone(), site))
        }
        None => None,
    };

    #[cfg(test)]
    {
        let pause_ms = POST_VERIFY_PAUSE_MS.load(Ordering::SeqCst);
        if pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
    }

    // R2 Finding #7: Recheck absolute deadline & invite expiry IMMEDIATELY before
    // this device's first persistent disk write (`install_or_reseal` / `add_vault`).
    if live_now(started, base_now_unix) >= effective_exp || Instant::now() >= deadline {
        return Err(MobileError::Expired {
            message: "pairing invite expired before vault could be saved".into(),
        });
    }

    if let Some((pack, sealed, site)) = &verified_base {
        deadbolt_engine::store::install_or_reseal(engine.store(), invite.vault, pack, sealed, site)
            .map_err(MobileError::from_anyhow)?;
    }
    engine.add_vault(vault).map_err(MobileError::from_anyhow)?;
    if !proofs.is_empty() {
        drop(engine.save_proofs(&invite.vault));
    }
    engine.learn(
        &inviter,
        Some(&offer.inviter_name),
        None,
        Default::default(),
    );
    drop(engine.save_peers());

    let remote_cfg = welcome.remote.or(match &invite.transport {
        PairTransport::Remote { config } => Some(config.clone()),
        PairTransport::LanHttp { .. } => None,
    });
    if let Some(cfg) = remote_cfg {
        save_saved(
            engine.store(),
            &invite.vault,
            Some(&SavedRemote {
                remote: cfg,
                last_sync: None,
            }),
        )?;
        save_anchor(engine.store(), &invite.vault, &SyncAnchor::default())?;
    }

    Ok(invite.vault)
}
