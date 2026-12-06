use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_core::v2::{
    DeviceKeys, EpochGraph, EpochKeyring, Frame, FrameId, FrameKind, FraudProof, MemberOp, Pack,
    sign_join_consent,
};
use deadbolt_core::{DeviceId, PackSite, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::{ByteRange, ObjStore, PutOutcome, SyncAnchor};

use super::{
    INVITE_VERSION, JOIN_TAG, MAX_JOINER_EXCHANGE_SECS, MAX_OFFER_BYTES, MAX_WELCOME_BYTES,
    OFFER_TAG, PairJoin, PairOffer, PairTransport, PairWelcome, QrInvite, WELCOME_TAG,
    open_envelope, seal_envelope, verify_offer_lineage,
};
use crate::remote::{RemoteBackend, SavedRemote, remote_err, run_async, save_anchor, save_saved};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, MobilePairPreview, MobileRemoteConfig, Result};

#[cfg(test)]
fn post_verify_pauses() -> &'static std::sync::Mutex<std::collections::HashMap<VaultId, u64>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<VaultId, u64>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
pub(crate) fn set_post_verify_pause_ms_for_test(vault: VaultId, ms: u64) {
    let mut map = post_verify_pauses()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if ms == 0 {
        map.remove(&vault);
    } else {
        map.insert(vault, ms);
    }
}

/// Key-free cleanup tracker hoisted outside `prepare_accept_invite` so outer
/// cancellation (`MobileSession::lock()`) or budget expiry still deletes
/// stranded `.j` objects unless `PUT` explicitly returned `AlreadyExists`.
pub(crate) struct JoinCleanupState {
    transport: PairTransport,
    paths: Vec<String>,
    put_started: AtomicBool,
    already_existed: AtomicBool,
    cleaned: AtomicBool,
}

impl JoinCleanupState {
    pub(crate) fn from_invite(invite: &QrInvite) -> Self {
        let paths = if invite.transport.is_lan() {
            vec![invite.welcome_path()]
        } else {
            vec![
                invite.join_path(),
                invite.offer_path(),
                invite.welcome_path(),
            ]
        };
        Self {
            transport: invite.transport.clone(),
            paths,
            put_started: AtomicBool::new(false),
            already_existed: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
        }
    }

    fn claim(&self) -> bool {
        self.put_started.load(Ordering::SeqCst)
            && !self.already_existed.load(Ordering::SeqCst)
            && !self.cleaned.swap(true, Ordering::SeqCst)
    }

    async fn delete_paths(&self, store: &RemoteBackend, per_op: Duration) {
        for path in &self.paths {
            drop(tokio::time::timeout(per_op, store.delete(path)).await);
        }
    }

    /// Sole owner of pairing object cleanup, executed outside the cancellable
    /// `prepare_accept_invite` future so `lock()` or budget expiry cannot abort
    /// deletion after claiming ownership.
    pub(crate) fn run_if_needed(self: &Arc<Self>) {
        if !self.claim() {
            return;
        }
        let state = self.clone();
        drop(run_async(async move {
            let Ok(store) = state.transport.open_store() else {
                return Ok(());
            };
            let handle = tokio::spawn(async move {
                drop(
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        state.delete_paths(&store, Duration::from_secs(1)),
                    )
                    .await,
                );
            });
            // Wait briefly so responsive stores finish deleting `.j` before
            // `accept_qr_invite` returns, while blackholed endpoints detach
            // after 250 ms (`< 1 s`) and finish under the 2 s task cap.
            drop(tokio::time::timeout(Duration::from_millis(250), handle).await);
            Ok(())
        }));
    }
}

pub(crate) struct PreparedJoin {
    pub vault_id: VaultId,
    pub vault: Vault,
    pub proofs: Vec<FraudProof>,
    pub inviter: DeviceId,
    pub inviter_name: String,
    pub verified_base: Option<(Pack, Vec<u8>, PackSite)>,
    pub remote_cfg: Option<MobileRemoteConfig>,
    pub started: Instant,
    pub base_now_unix: u64,
    pub effective_exp: u64,
    pub deadline: Instant,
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

fn check_live_deadline(
    started: Instant,
    base_now_unix: u64,
    effective_exp: u64,
    deadline: Instant,
    msg: &'static str,
) -> Result<()> {
    if live_now(started, base_now_unix) >= effective_exp || Instant::now() >= deadline {
        return Err(MobileError::Expired {
            message: msg.into(),
        });
    }
    Ok(())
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

/// Inspects a `dbjoin1:` QR invite without writing to disk or transmitting keys.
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

/// Runs the network + cryptographic verification half of `accept_invite` without
/// holding `MobileSession`'s mutex.
pub(crate) async fn prepare_accept_invite(
    invite: QrInvite,
    keys: DeviceKeys,
    device_name: String,
    now_unix: u64,
    cleanup: Arc<JoinCleanupState>,
) -> Result<PreparedJoin> {
    let started = Instant::now();
    invite.check_live(now_unix)?;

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
    check_live_deadline(
        started,
        now_unix,
        effective_exp,
        deadline,
        "pairing invite expired before join could be submitted",
    )?;

    let consent = sign_join_consent(&keys, &invite.vault, &inviter);
    let join = PairJoin {
        v: INVITE_VERSION,
        device: keys.device_id().to_string(),
        device_name,
        kem: deadbolt_core::hex(keys.kem_public().as_bytes()),
        net: deadbolt_core::hex(keys.net_public().as_bytes()),
        consent: deadbolt_core::hex(consent.consent.as_bytes()),
        net_proof: deadbolt_core::hex(consent.net_proof.as_bytes()),
    };
    let sealed_join = seal_envelope(JOIN_TAG, &invite, &join)?;

    cleanup.put_started.store(true, Ordering::SeqCst);
    let outcome: Result<PreparedJoin> = async {
        match within_deadline(deadline, async {
            let res = store
                .put(&invite.join_path(), &sealed_join, true)
                .await
                .map_err(remote_err);
            if matches!(res, Ok(PutOutcome::AlreadyExists)) {
                cleanup.already_existed.store(true, Ordering::SeqCst);
            }
            res
        })
        .await?
        {
            PutOutcome::Created => {}
            PutOutcome::AlreadyExists => {
                return Err(MobileError::Conflict {
                    message:
                        "this pairing QR code was already used; run `deadbolt pair --qr` again"
                            .into(),
                });
            }
        }
        verify_welcome_after_join(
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

    // Cleanup runs solely in the caller's outer `JoinCleanupState::run_if_needed()`
    // outside the cancellable `run_net` future so `lock()` / timeout cannot drop it
    // after `claim()`.
    outcome
}

/// Commits a verified `PreparedJoin` into `engine` under a short critical section.
pub(crate) fn commit_accepted_invite(engine: &mut Engine, p: PreparedJoin) -> Result<VaultId> {
    engine
        .available(p.vault_id)
        .map_err(MobileError::from_anyhow)?;
    if engine.contains_vault(&p.vault_id) {
        return Err(MobileError::Conflict {
            message: "this device already holds that vault".into(),
        });
    }
    check_live_deadline(
        p.started,
        p.base_now_unix,
        p.effective_exp,
        p.deadline,
        "pairing invite expired before vault could be saved",
    )?;
    if let Some((pack, sealed, site)) = &p.verified_base {
        deadbolt_engine::store::install_or_reseal(engine.store(), p.vault_id, pack, sealed, site)
            .map_err(MobileError::from_anyhow)?;
    }
    engine
        .add_vault(p.vault)
        .map_err(MobileError::from_anyhow)?;
    if !p.proofs.is_empty() {
        drop(engine.save_proofs(&p.vault_id));
    }
    engine.learn(&p.inviter, Some(&p.inviter_name), None, Default::default());
    drop(engine.save_peers());

    if let Some(cfg) = p.remote_cfg {
        save_saved(
            engine.store(),
            &p.vault_id,
            Some(&SavedRemote {
                remote: cfg,
                last_sync: None,
            }),
        )?;
        save_anchor(engine.store(), &p.vault_id, &SyncAnchor::default())?;
    }
    Ok(p.vault_id)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper running under prepare_accept_invite's pre-PUT cleanup scope"
)]
async fn verify_welcome_after_join(
    store: &RemoteBackend,
    invite: &QrInvite,
    offer: &PairOffer,
    inviter: DeviceId,
    keys: &DeviceKeys,
    started: Instant,
    base_now_unix: u64,
    effective_exp: u64,
    deadline: Instant,
) -> Result<PreparedJoin> {
    let welcome_bytes = loop {
        check_live_deadline(
            started,
            base_now_unix,
            effective_exp,
            deadline,
            "timed out waiting for inviter welcome",
        )?;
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

    check_live_deadline(
        started,
        base_now_unix,
        effective_exp,
        deadline,
        "pairing invite expired before welcome could be verified",
    )?;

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
            let site = PackSite {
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
        let pause_ms = post_verify_pauses()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&invite.vault)
            .copied()
            .unwrap_or(0);
        if pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
    }

    check_live_deadline(
        started,
        base_now_unix,
        effective_exp,
        deadline,
        "pairing invite expired before vault could be saved",
    )?;

    let remote_cfg = welcome.remote.or(match &invite.transport {
        PairTransport::Remote { config } => Some(config.clone()),
        PairTransport::LanHttp { .. } => None,
    });

    Ok(PreparedJoin {
        vault_id: invite.vault,
        vault,
        proofs,
        inviter,
        inviter_name: offer.inviter_name.clone(),
        verified_base,
        remote_cfg,
        started,
        base_now_unix,
        effective_exp,
        deadline,
    })
}
