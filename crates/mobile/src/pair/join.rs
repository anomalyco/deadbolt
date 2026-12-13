use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_core::v2::{
    DeviceKeys, EpochGraph, EpochKeyring, Frame, FrameId, FrameKind, FraudProof, LogKind, MemberOp,
    Pack, sign_join_consent,
};
use deadbolt_core::{DeviceId, PackSite, Vault, VaultId, valid_name};
use deadbolt_engine::Engine;
use deadbolt_remote::{ObjStore, PutOutcome, SyncAnchor};

use super::{
    INVITE_VERSION, JOIN_TAG, MAX_JOIN_BYTES, MAX_JOINER_EXCHANGE_SECS, MAX_OFFER_BYTES,
    MAX_WELCOME_BYTES, OFFER_TAG, PairJoin, PairOffer, PairTransport, PairWelcome, QrInvite,
    VaultJoinConsent, VaultWelcome, VerifiedVaultOffer, WELCOME_TAG, get_capped_object,
    open_envelope, seal_envelope, verify_offer_lineage,
};
use crate::remote::{RemoteBackend, SavedRemote, remote_err, run_async, save_anchor, save_saved};
use crate::store::open_sealed_pack;
use crate::types::{
    MobileError, MobilePairPreview, MobilePairVaultPreview, MobileRemoteConfig, Result,
};

#[cfg(test)]
fn post_verify_pauses() -> &'static std::sync::Mutex<HashMap<VaultId, u64>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<HashMap<VaultId, u64>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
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

pub(crate) struct PreparedVaultJoin {
    pub vault_id: VaultId,
    pub vault: Vault,
    pub proofs: Vec<FraudProof>,
    pub verified_base: Option<(Pack, Vec<u8>, PackSite)>,
    pub remote_cfg: Option<MobileRemoteConfig>,
}

pub(crate) struct PreparedMultiJoin {
    pub vaults: Vec<PreparedVaultJoin>,
    pub inviter: DeviceId,
    pub inviter_name: String,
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
) -> Result<(PairOffer, DeviceId, Vec<VerifiedVaultOffer>)> {
    invite.check_live(live_now(started, base_now_unix))?;
    let bytes = within_deadline(
        deadline,
        get_capped_object(
            store,
            &invite.offer_path(),
            MAX_OFFER_BYTES,
            "pairing offer",
        ),
    )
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
    let offer: PairOffer = open_envelope(OFFER_TAG, invite, bytes)?;
    let (inviter, verified) = verify_offer_lineage(invite, &offer, now_after)?;
    Ok((offer, inviter, verified))
}

/// Inspects a `dbjoin1:` QR invite without writing to disk or transmitting keys.
pub async fn inspect_invite(
    qr_payload: &str,
    held_vaults: &HashSet<VaultId>,
    now_unix: u64,
) -> Result<MobilePairPreview> {
    let started = Instant::now();
    let invite = QrInvite::decode(qr_payload)?;
    invite.check_live(now_unix)?;
    let ttl_budget = invite
        .expires_unix
        .saturating_sub(now_unix)
        .clamp(1, MAX_JOINER_EXCHANGE_SECS);
    let deadline = started + Duration::from_secs(ttl_budget);
    let store = invite.transport.open_store()?;
    let (offer, inviter, verified) =
        fetch_verified_offer(&store, &invite, started, now_unix, deadline).await?;
    let inviter_name = sanitize_untrusted_text(&offer.inviter_name, 64);
    let vaults = verified
        .into_iter()
        .map(|vo| MobilePairVaultPreview {
            vault_id: vo.vault_id.to_string(),
            name: vo.vault_name,
            already_joined: held_vaults.contains(&vo.vault_id),
            has_remote: vo.has_remote,
        })
        .collect();
    Ok(MobilePairPreview {
        vaults,
        inviter_device: inviter.to_string(),
        inviter_name: if inviter_name.is_empty() {
            inviter.to_string().chars().take(8).collect()
        } else {
            inviter_name
        },
        fingerprint: invite.fingerprint(),
        expires_unix: invite.expires_unix.min(offer.expires_unix),
        transport: invite.transport.label().to_owned(),
    })
}

/// Runs the network + cryptographic verification half of `accept_qr_invite` without
/// holding `MobileSession`'s mutex.
pub(crate) async fn prepare_accept_invite(
    invite: QrInvite,
    selected_vaults: Vec<VaultId>,
    keys: DeviceKeys,
    device_name: String,
    now_unix: u64,
    cleanup: Arc<JoinCleanupState>,
) -> Result<PreparedMultiJoin> {
    let started = Instant::now();
    invite.check_live(now_unix)?;

    let store = invite.transport.open_store()?;
    let initial_budget = invite
        .expires_unix
        .saturating_sub(now_unix)
        .clamp(1, MAX_JOINER_EXCHANGE_SECS);
    let initial_deadline = started + Duration::from_secs(initial_budget);
    let (offer, inviter, verified_offers) =
        fetch_verified_offer(&store, &invite, started, now_unix, initial_deadline).await?;

    let offered_ids: HashSet<VaultId> = verified_offers.iter().map(|v| v.vault_id).collect();
    for vid in &selected_vaults {
        if !offered_ids.contains(vid) {
            return Err(MobileError::InvalidInput {
                message: format!("selected vault {vid} is not offered by this QR invite"),
            });
        }
    }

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

    let vault_consents: Vec<VaultJoinConsent> = selected_vaults
        .iter()
        .map(|vid| {
            let c = sign_join_consent(&keys, vid, &inviter);
            VaultJoinConsent {
                vault: vid.to_string(),
                consent: deadbolt_core::hex(c.consent.as_bytes()),
                net_proof: deadbolt_core::hex(c.net_proof.as_bytes()),
            }
        })
        .collect();

    let join = PairJoin {
        v: INVITE_VERSION,
        device_id: keys.device_id().to_string(),
        device_name,
        kem_pub: deadbolt_core::hex(keys.kem_public().as_bytes()),
        net_pub: deadbolt_core::hex(keys.net_public().as_bytes()),
        vault_consents,
    };
    let sealed_join = seal_envelope(JOIN_TAG, &invite, &join)?;
    if sealed_join.len() as u64 > MAX_JOIN_BYTES {
        return Err(MobileError::InvalidInput {
            message: format!("pairing join exceeds maximum size of {MAX_JOIN_BYTES} bytes"),
        });
    }

    cleanup.put_started.store(true, Ordering::SeqCst);
    let outcome: Result<PreparedMultiJoin> = async {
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
                    message: "this pairing QR code was already used; show a new one".into(),
                });
            }
        }
        verify_welcome_after_join(
            &store,
            &invite,
            &offer,
            &selected_vaults,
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

/// Commits all verified vaults from `PreparedMultiJoin` into `engine` under a
/// short critical section after pre-validating every vault before writing any.
pub(crate) fn commit_accepted_invites(
    engine: &mut Engine,
    p: PreparedMultiJoin,
) -> Result<Vec<VaultId>> {
    check_live_deadline(
        p.started,
        p.base_now_unix,
        p.effective_exp,
        p.deadline,
        "pairing invite expired before vaults could be saved",
    )?;
    install_accepted_invites(engine, p)
}

/// Stores vaults a QR join verified, whenever that was: a device joining
/// before it is set up installs them once its passphrase is chosen, after
/// the invite itself has expired.
pub(crate) fn install_accepted_invites(
    engine: &mut Engine,
    p: PreparedMultiJoin,
) -> Result<Vec<VaultId>> {
    for pv in &p.vaults {
        engine
            .available(pv.vault_id)
            .map_err(MobileError::from_anyhow)?;
        if engine.contains_vault(&pv.vault_id) {
            return Err(MobileError::Conflict {
                message: format!("this device already holds vault {}", pv.vault_id),
            });
        }
    }

    let mut added_ids = Vec::with_capacity(p.vaults.len());
    for pv in p.vaults {
        if let Some((pack, sealed, site)) = &pv.verified_base {
            deadbolt_engine::store::install_or_reseal(
                engine.store(),
                pv.vault_id,
                pack,
                sealed,
                site,
            )
            .map_err(MobileError::from_anyhow)?;
        }
        engine
            .add_vault(pv.vault)
            .map_err(MobileError::from_anyhow)?;
        if !pv.proofs.is_empty() {
            drop(engine.save_proofs(&pv.vault_id));
        }
        if let Some(cfg) = pv.remote_cfg {
            save_saved(
                engine.store(),
                &pv.vault_id,
                Some(&SavedRemote {
                    remote: cfg,
                    last_sync: None,
                }),
            )?;
            save_anchor(engine.store(), &pv.vault_id, &SyncAnchor::default())?;
        }
        added_ids.push(pv.vault_id);
    }

    engine.learn(&p.inviter, Some(&p.inviter_name), None, Default::default());
    drop(engine.save_peers());

    Ok(added_ids)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper running under prepare_accept_invite's pre-PUT cleanup scope"
)]
async fn verify_welcome_after_join(
    store: &RemoteBackend,
    invite: &QrInvite,
    offer: &PairOffer,
    selected_vaults: &[VaultId],
    inviter: DeviceId,
    keys: &DeviceKeys,
    started: Instant,
    base_now_unix: u64,
    effective_exp: u64,
    deadline: Instant,
) -> Result<PreparedMultiJoin> {
    let welcome_bytes = loop {
        check_live_deadline(
            started,
            base_now_unix,
            effective_exp,
            deadline,
            "timed out waiting for inviter welcome",
        )?;
        if let Some(bytes) = within_deadline(
            deadline,
            get_capped_object(
                store,
                &invite.welcome_path(),
                MAX_WELCOME_BYTES,
                "pairing welcome",
            ),
        )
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

    let welcome: PairWelcome = open_envelope(WELCOME_TAG, invite, welcome_bytes)?;
    if welcome.v != INVITE_VERSION || welcome.inviter != inviter.to_string() {
        return Err(MobileError::Forbidden {
            message: "welcome envelope does not match expected inviter or version".into(),
        });
    }
    if welcome.vaults.len() != selected_vaults.len() {
        return Err(MobileError::Forbidden {
            message: "welcome vault set does not match selected vaults".into(),
        });
    }

    let selected_set: HashSet<VaultId> = selected_vaults.iter().copied().collect();
    let mut welcome_by_id: HashMap<VaultId, &VaultWelcome> =
        HashMap::with_capacity(welcome.vaults.len());
    for vw in &welcome.vaults {
        let vid = VaultId::from_hex(&vw.vault).ok_or_else(|| MobileError::Forbidden {
            message: "invalid vault id in welcome".into(),
        })?;
        if !selected_set.contains(&vid) || welcome_by_id.insert(vid, vw).is_some() {
            return Err(MobileError::Forbidden {
                message: "welcome vault set does not match selected vaults".into(),
            });
        }
    }

    let mut prepared_vaults = Vec::with_capacity(selected_vaults.len());
    for &vid in selected_vaults {
        let Some(&vw) = welcome_by_id.get(&vid) else {
            return Err(MobileError::Forbidden {
                message: "welcome missing a selected vault".into(),
            });
        };
        prepared_vaults.push(verify_single_vault_welcome(vid, vw, inviter, keys)?);
    }

    #[cfg(test)]
    {
        let pause_ms = {
            let map = post_verify_pauses()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            selected_vaults
                .iter()
                .filter_map(|vid| map.get(vid).copied())
                .max()
                .unwrap_or(0)
        };
        if pause_ms > 0 {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
    }

    check_live_deadline(
        started,
        base_now_unix,
        effective_exp,
        deadline,
        "pairing invite expired before vaults could be saved",
    )?;

    Ok(PreparedMultiJoin {
        vaults: prepared_vaults,
        inviter,
        inviter_name: sanitize_untrusted_text(&offer.inviter_name, 64),
        started,
        base_now_unix,
        effective_exp,
        deadline,
    })
}

fn verify_single_vault_welcome(
    vault_id: VaultId,
    vw: &VaultWelcome,
    inviter: DeviceId,
    keys: &DeviceKeys,
) -> Result<PreparedVaultJoin> {
    if !valid_name(&vw.vault_name) {
        return Err(MobileError::Forbidden {
            message: "welcome carries an invalid vault name".into(),
        });
    }
    if vw.member_frames.is_empty() {
        return Err(MobileError::Forbidden {
            message: "welcome carries no membership frames".into(),
        });
    }

    let mut frames = Vec::with_capacity(vw.member_frames.len() + vw.tail_frames.len());
    for raw in &vw.member_frames {
        let f = Frame::decode(raw).map_err(|e| MobileError::Corrupt {
            message: format!("invalid member frame in welcome: {e}"),
        })?;
        if f.header().kind != FrameKind::Member || f.header().vault != vault_id {
            return Err(MobileError::Forbidden {
                message: "welcome member_frames contains non-member or wrong-vault frame".into(),
            });
        }
        frames.push(f);
    }
    for raw in &vw.tail_frames {
        let f = Frame::decode(raw).map_err(|e| MobileError::Corrupt {
            message: format!("invalid tail frame in welcome: {e}"),
        })?;
        if f.header().kind.log_kind() != LogKind::Data || f.header().vault != vault_id {
            return Err(MobileError::Forbidden {
                message: "welcome tail_frames contains non-data or wrong-vault frame".into(),
            });
        }
        frames.push(f);
    }

    let mut proofs = Vec::with_capacity(vw.proofs.len());
    for raw in &vw.proofs {
        let proof = FraudProof::decode(raw).map_err(|e| MobileError::Corrupt {
            message: format!("invalid fraud proof in welcome: {e}"),
        })?;
        if proof.verified().vault != vault_id {
            return Err(MobileError::Forbidden {
                message: "welcome fraud proof belongs to another vault".into(),
            });
        }
        proofs.push(proof);
    }

    let mut vault = Vault::open(keys, frames).map_err(|e| MobileError::Forbidden {
        message: format!("welcome vault failed verification: {e}"),
    })?;
    vault.add_proofs(proofs.iter().cloned());
    if vault.id() != vault_id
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
            && f.header().vault == vault_id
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

    let verified_base = match &vw.base_pack {
        Some((ckpt_hex, sealed)) => {
            let ckpt_bytes: [u8; 32] =
                deadbolt_engine::unhex(ckpt_hex).map_err(|_| MobileError::Corrupt {
                    message: "invalid base checkpoint id in welcome".into(),
                })?;
            let ckpt_id = FrameId::from_bytes(ckpt_bytes);
            let pack = open_sealed_pack(sealed, vault_id, &|e| vault.epoch_key(e).cloned())?;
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
                vault: vault_id,
                push_records: vault.push_record_ids().clone(),
                author: f.author,
                seq: f.seq,
                epoch: f.epoch,
                key,
            };
            Some((pack, sealed.clone(), site))
        }
        None => None,
    };

    verify_checkpoint_frontier_completeness(
        &vault,
        verified_base
            .as_ref()
            .map(|(pack, _, _)| &pack.meta.frontier),
    )?;

    if let Some(cfg) = &vw.remote_config {
        RemoteBackend::open(cfg)?;
    }

    Ok(PreparedVaultJoin {
        vault_id,
        vault,
        proofs,
        verified_base,
        remote_cfg: vw.remote_config.clone(),
    })
}

fn verify_checkpoint_frontier_completeness(
    vault: &Vault,
    base_frontier: Option<&std::collections::BTreeMap<DeviceId, (u64, FrameId)>>,
) -> Result<()> {
    let mut held_data: HashMap<(DeviceId, u64), HashSet<FrameId>> = HashMap::new();
    let mut total_data_frames: u64 = 0;
    for frame in vault.frames() {
        let h = frame.header();
        if h.kind.log_kind() == LogKind::Data {
            total_data_frames = total_data_frames.saturating_add(1);
            held_data
                .entry((h.author, h.seq))
                .or_default()
                .insert(frame.id());
        }
    }

    for (f, p) in vault.checkpoints() {
        if vault.is_disputed(&f.id) {
            continue;
        }
        for &(author, seq, expected_id) in &p.frontier {
            let start_seq = match base_frontier.and_then(|bf| bf.get(&author)) {
                Some(&(base_seq, base_id)) => {
                    if seq < base_seq {
                        continue;
                    }
                    if seq == base_seq {
                        if expected_id != base_id {
                            return Err(MobileError::Forbidden {
                                message:
                                    "welcome checkpoint frontier conflicts with installed base pack"
                                        .into(),
                            });
                        }
                        continue;
                    }
                    base_seq + 1
                }
                None => 0,
            };
            let span = (seq - start_seq).saturating_add(1);
            if span > total_data_frames {
                return Err(MobileError::Forbidden {
                    message: "welcome omitted frames required by an undisputed checkpoint".into(),
                });
            }
            for s in start_seq..=seq {
                let Some(ids) = held_data.get(&(author, s)) else {
                    return Err(MobileError::Forbidden {
                        message: "welcome omitted frames required by an undisputed checkpoint"
                            .into(),
                    });
                };
                if s == seq && !ids.contains(&expected_id) {
                    return Err(MobileError::Forbidden {
                        message: "welcome tail frame does not match undisputed checkpoint frontier"
                            .into(),
                    });
                }
            }
        }
    }
    Ok(())
}
