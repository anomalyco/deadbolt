//! AEAD-authenticated QR device pairing (`dbjoin1:<base64url>`).
//!
//! Shared between `deadbolt-mobile` (joiner) and `deadbolt-cli` (`deadbolt pair --qr`
//! inviter) so wire envelopes, domain-separated AEAD tags, single-use `.j`
//! burn semantics, and v2 recovery-lineage verification exist in one place.

use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use deadbolt_core::approve::{new_request_id, request_unix_ms, sanitize_untrusted_text};
use deadbolt_core::v2::{
    DeviceKeys, EpochGraph, EpochKeyring, Frame, FrameId, FrameKind, FraudProof, JoinConsent,
    KemPublic, NONCE_LEN, NetPublic, aead_open, aead_seal, padme_pad, padme_unpad,
    sign_join_consent,
};
use deadbolt_core::{DeviceId, Signature, Vault, VaultId, valid_name};
use deadbolt_engine::Engine;
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{Area, ByteRange, ObjStore, PutOutcome, SyncAnchor};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::remote::{
    RemoteBackend, SavedRemote, remote_err, save_anchor, save_saved, validate_lan_pair_url,
};
use crate::store::open_sealed_pack;
use crate::types::{MobileError, MobilePairPreview, MobileRemoteConfig, Result};

pub const QR_PREFIX: &str = "dbjoin1:";
pub const INVITE_VERSION: u8 = 1;
pub const INVITE_TTL_SECS: u64 = 300;
const INVITE_GC_TTL_MS: u64 = 600_000;
const OFFER_TAG: &[u8] = b"deadbolt/v2 qr pair offer\0";
const JOIN_TAG: &[u8] = b"deadbolt/v2 qr pair join\0";
const WELCOME_TAG: &[u8] = b"deadbolt/v2 qr pair welcome\0";
const MAX_OFFER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_JOIN_BYTES: u64 = 32 * 1024;
const MAX_WELCOME_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum PairTransport {
    Remote { config: MobileRemoteConfig },
    LanHttp { url: String },
}

impl PairTransport {
    pub fn open_store(&self) -> Result<RemoteBackend> {
        match self {
            Self::Remote { config } => RemoteBackend::open(config),
            Self::LanHttp { url } => RemoteBackend::open_lan_pair(url),
        }
    }

    pub fn is_lan(&self) -> bool {
        matches!(self, Self::LanHttp { .. })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct WireInvite {
    v: u8,
    vault: String,
    id: String,
    key: String,
    exp: u64,
    t: PairTransport,
}

#[derive(Clone)]
pub struct QrInvite {
    pub vault: VaultId,
    pub invite_id: [u8; 16],
    pub key: Zeroizing<[u8; 32]>,
    pub expires_unix: u64,
    pub transport: PairTransport,
}

impl std::fmt::Debug for QrInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrInvite")
            .field("vault", &self.vault)
            .field("fingerprint", &self.fingerprint())
            .field("expires_unix", &self.expires_unix)
            .finish_non_exhaustive()
    }
}

impl QrInvite {
    pub fn generate(
        vault: VaultId,
        transport: PairTransport,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<Self> {
        if let PairTransport::LanHttp { url } = &transport
            && !url.starts_with("https://mem.deadbolt.test/")
        {
            validate_lan_pair_url(url)?;
        }
        let invite_id = new_request_id(now_unix.saturating_mul(1000)).map_err(|e| {
            MobileError::InvalidInput {
                message: e.to_string(),
            }
        })?;
        let key = crate::store::random_key()?;
        Ok(Self {
            vault,
            invite_id,
            key,
            expires_unix: now_unix.saturating_add(ttl_secs.clamp(15, INVITE_TTL_SECS)),
            transport,
        })
    }

    pub fn fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("deadbolt/v2 qr pair fingerprint");
        h.update(self.vault.as_bytes());
        h.update(&self.invite_id);
        h.update(self.key.as_ref());
        let hex = h.finalize().to_hex();
        hex[..8].to_string()
    }

    pub fn encode(&self) -> Result<String> {
        let wire = WireInvite {
            v: INVITE_VERSION,
            vault: self.vault.to_string(),
            id: deadbolt_core::hex(&self.invite_id),
            key: BASE64URL_NOPAD.encode(self.key.as_ref()),
            exp: self.expires_unix,
            t: self.transport.clone(),
        };
        let json =
            Zeroizing::new(
                serde_json::to_vec(&wire).map_err(|e| MobileError::InvalidInput {
                    message: e.to_string(),
                })?,
            );
        Ok(format!("{QR_PREFIX}{}", BASE64URL_NOPAD.encode(&json)))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let body = raw
            .trim()
            .strip_prefix(QR_PREFIX)
            .ok_or_else(|| MobileError::InvalidInput {
                message: "not a Deadbolt pairing QR code (expected dbjoin1:...)".into(),
            })?;
        let decoded = Zeroizing::new(BASE64URL_NOPAD.decode(body.as_bytes()).map_err(|_| {
            MobileError::InvalidInput {
                message: "malformed pairing QR payload".into(),
            }
        })?);
        let wire: WireInvite =
            serde_json::from_slice(&decoded).map_err(|_| MobileError::InvalidInput {
                message: "malformed pairing QR JSON".into(),
            })?;
        if wire.v != INVITE_VERSION {
            return Err(MobileError::InvalidInput {
                message: format!("unsupported pairing QR version {}", wire.v),
            });
        }
        let vault = VaultId::from_hex(&wire.vault).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid vault id in pairing QR".into(),
        })?;
        let invite_id: [u8; 16] =
            deadbolt_engine::unhex(&wire.id).map_err(|_| MobileError::InvalidInput {
                message: "invalid invite id in pairing QR".into(),
            })?;
        let key_vec =
            Zeroizing::new(BASE64URL_NOPAD.decode(wire.key.as_bytes()).map_err(|_| {
                MobileError::InvalidInput {
                    message: "invalid invite key in pairing QR".into(),
                }
            })?);
        let key_arr: [u8; 32] =
            key_vec
                .as_slice()
                .try_into()
                .map_err(|_| MobileError::InvalidInput {
                    message: "invite key must be 32 bytes".into(),
                })?;
        if let PairTransport::LanHttp { url } = &wire.t
            && !url.starts_with("https://mem.deadbolt.test/")
        {
            validate_lan_pair_url(url)?;
        }
        Ok(Self {
            vault,
            invite_id,
            key: Zeroizing::new(key_arr),
            expires_unix: wire.exp,
            transport: wire.t,
        })
    }

    pub fn check_live(&self, now_unix: u64) -> Result<()> {
        if now_unix >= self.expires_unix {
            return Err(MobileError::Expired {
                message: "this pairing QR code has expired; run `deadbolt pair --qr` again".into(),
            });
        }
        Ok(())
    }

    pub fn offer_path(&self) -> String {
        format!(
            "{}{}.o",
            area_prefix(&self.vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }

    pub fn join_path(&self) -> String {
        format!(
            "{}{}.j",
            area_prefix(&self.vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }

    pub fn welcome_path(&self) -> String {
        format!(
            "{}{}.w",
            area_prefix(&self.vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }
}

#[derive(Serialize, Deserialize)]
pub struct PairOffer {
    pub v: u8,
    pub vault: String,
    pub vault_name: String,
    pub inviter: String,
    pub inviter_name: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
    /// Signed `Member` frames from genesis so the joiner verifies inviter
    /// lineage back to the `class = 0` recovery root BEFORE sending consent!
    pub member_frames: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
pub struct PairJoin {
    pub v: u8,
    pub device: String,
    pub device_name: String,
    pub kem: String,
    pub net: String,
    pub consent: String,
    pub net_proof: String,
}

impl PairJoin {
    pub fn parse(&self) -> Result<(DeviceId, String, KemPublic, NetPublic, JoinConsent)> {
        if self.v != INVITE_VERSION {
            return Err(MobileError::InvalidInput {
                message: "unsupported PairJoin version".into(),
            });
        }
        let dev = DeviceId::from_hex(&self.device).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid joiner device id".into(),
        })?;
        let kem = KemPublic::from_bytes(deadbolt_engine::unhex(&self.kem).map_err(|_| {
            MobileError::InvalidInput {
                message: "invalid joiner KEM public key".into(),
            }
        })?);
        let net = NetPublic::from_bytes(deadbolt_engine::unhex(&self.net).map_err(|_| {
            MobileError::InvalidInput {
                message: "invalid joiner net public key".into(),
            }
        })?);
        let consent = JoinConsent {
            net,
            consent: Signature::from_bytes(deadbolt_engine::unhex(&self.consent).map_err(
                |_| MobileError::InvalidInput {
                    message: "invalid join consent signature".into(),
                },
            )?),
            net_proof: Signature::from_bytes(deadbolt_engine::unhex(&self.net_proof).map_err(
                |_| MobileError::InvalidInput {
                    message: "invalid join net_proof signature".into(),
                },
            )?),
        };
        let label = sanitize_untrusted_text(&self.device_name, 64);
        Ok((
            dev,
            if label.is_empty() {
                "iPhone".into()
            } else {
                label
            },
            kem,
            net,
            consent,
        ))
    }
}

#[derive(Serialize, Deserialize)]
pub struct PairWelcome {
    pub v: u8,
    pub vault: String,
    pub vault_name: String,
    pub inviter: String,
    pub inviter_name: String,
    pub frames: Vec<Vec<u8>>,
    pub proofs: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_pack: Option<(String, Vec<u8>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<MobileRemoteConfig>,
}

fn envelope_aad(tag: &[u8], invite: &QrInvite) -> Vec<u8> {
    [tag, invite.vault.as_bytes(), &invite.invite_id].concat()
}

fn seal_envelope<T: Serialize>(tag: &[u8], invite: &QrInvite, value: &T) -> Result<Vec<u8>> {
    let json =
        Zeroizing::new(
            serde_json::to_vec(value).map_err(|e| MobileError::InvalidInput {
                message: e.to_string(),
            })?,
        );
    let padded = Zeroizing::new(padme_pad(&json).map_err(|e| MobileError::InvalidInput {
        message: e.to_string(),
    })?);
    let aad = envelope_aad(tag, invite);
    let (nonce, ct) =
        aead_seal(&invite.key, &aad, &padded).map_err(|e| MobileError::InvalidInput {
            message: e.to_string(),
        })?;
    Ok([nonce.as_slice(), &ct].concat())
}

fn open_envelope<T: serde::de::DeserializeOwned>(
    tag: &[u8],
    invite: &QrInvite,
    sealed: &[u8],
) -> Result<T> {
    let (nonce, ct) = sealed
        .split_at_checked(NONCE_LEN)
        .ok_or_else(|| MobileError::Corrupt {
            message: "truncated pairing envelope".into(),
        })?;
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| MobileError::Corrupt {
        message: "invalid pairing nonce".into(),
    })?;
    let aad = envelope_aad(tag, invite);
    let padded = aead_open(&invite.key, nonce, &aad, ct).map_err(|_| MobileError::Forbidden {
        message: "pairing envelope failed authentication (wrong or tampered QR code)".into(),
    })?;
    let json = padme_unpad(&padded).map_err(|_| MobileError::Corrupt {
        message: "invalid pairing padding".into(),
    })?;
    serde_json::from_slice(json).map_err(|_| MobileError::Corrupt {
        message: "malformed pairing JSON".into(),
    })
}

/// Verifies that `offer`'s `member_frames` chain back to a valid `class = 0`
/// recovery root for `invite.vault` and currently authorize `offer.inviter`
/// as an active member — without touching disk!
fn verify_offer_lineage(invite: &QrInvite, offer: &PairOffer, now_unix: u64) -> Result<DeviceId> {
    if offer.v != INVITE_VERSION || offer.vault != invite.vault.to_string() {
        return Err(MobileError::Forbidden {
            message: "pairing offer does not match the QR vault".into(),
        });
    }
    if !valid_name(&offer.vault_name) {
        return Err(MobileError::InvalidInput {
            message: "pairing offer carries an invalid vault name".into(),
        });
    }
    if now_unix >= offer.expires_unix {
        return Err(MobileError::Expired {
            message: "pairing offer has expired".into(),
        });
    }
    let inviter = DeviceId::from_hex(&offer.inviter).ok_or_else(|| MobileError::Corrupt {
        message: "invalid inviter device id".into(),
    })?;
    if offer.member_frames.is_empty() {
        return Err(MobileError::Forbidden {
            message: "pairing offer carries no membership lineage".into(),
        });
    }
    let mut decoded = Vec::with_capacity(offer.member_frames.len());
    for raw in &offer.member_frames {
        let frame = Frame::decode(raw).map_err(|e| MobileError::Forbidden {
            message: format!("invalid membership frame in offer: {e}"),
        })?;
        if frame.header().kind != FrameKind::Member || frame.header().vault != invite.vault {
            return Err(MobileError::Forbidden {
                message: "offer contains non-member or wrong-vault frame".into(),
            });
        }
        decoded.push(frame);
    }
    let probe_keys = DeviceKeys::from_seed(&[0x55; 32]);
    let vault = Vault::open(&probe_keys, decoded).map_err(|e| MobileError::Forbidden {
        message: format!("inviter membership lineage failed verification: {e}"),
    })?;
    if vault.id() != invite.vault || vault.recovery_root().is_none() || !vault.is_member(&inviter) {
        return Err(MobileError::Forbidden {
            message: "inviter is not an active member of this vault's recovery lineage".into(),
        });
    }
    Ok(inviter)
}

pub async fn publish_offer(
    store: &impl ObjStore,
    invite: &QrInvite,
    offer: &PairOffer,
) -> Result<()> {
    let sealed = seal_envelope(OFFER_TAG, invite, offer)?;
    match store
        .put(&invite.offer_path(), &sealed, true)
        .await
        .map_err(remote_err)?
    {
        PutOutcome::Created => Ok(()),
        PutOutcome::AlreadyExists => Err(MobileError::Conflict {
            message: "pairing offer id collided".into(),
        }),
    }
}

pub async fn fetch_join(store: &impl ObjStore, invite: &QrInvite) -> Result<Option<PairJoin>> {
    let Some(bytes) = store
        .get(&invite.join_path(), Some(ByteRange::new(0, MAX_JOIN_BYTES)))
        .await
        .map_err(remote_err)?
    else {
        return Ok(None);
    };
    open_envelope(JOIN_TAG, invite, &bytes).map(Some)
}

pub async fn publish_welcome(
    store: &impl ObjStore,
    invite: &QrInvite,
    welcome: &PairWelcome,
) -> Result<()> {
    let sealed = seal_envelope(WELCOME_TAG, invite, welcome)?;
    match store
        .put(&invite.welcome_path(), &sealed, true)
        .await
        .map_err(remote_err)?
    {
        PutOutcome::Created => Ok(()),
        PutOutcome::AlreadyExists => Err(MobileError::Conflict {
            message: "pairing welcome already written".into(),
        }),
    }
}

pub async fn cleanup_invite(store: &impl ObjStore, invite: &QrInvite) {
    for path in [
        invite.offer_path(),
        invite.join_path(),
        invite.welcome_path(),
    ] {
        drop(store.delete(&path).await);
    }
}

pub(crate) async fn gc_expired_invites(store: &impl ObjStore, vault: VaultId, now_ms: u64) {
    let prefix = area_prefix(&vault, Area::Approve);
    let Ok(names) = store.list(&prefix, None).await else {
        return;
    };
    for name in names {
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(hex_id) = rest
            .strip_suffix(".o")
            .or_else(|| rest.strip_suffix(".j"))
            .or_else(|| rest.strip_suffix(".w"))
        else {
            continue;
        };
        let Ok(id) = deadbolt_engine::unhex::<16>(hex_id) else {
            continue;
        };
        if now_ms.saturating_sub(request_unix_ms(&id)) > INVITE_GC_TTL_MS {
            drop(store.delete(&name).await);
        }
    }
}

async fn fetch_verified_offer(
    store: &impl ObjStore,
    invite: &QrInvite,
    now_unix: u64,
) -> Result<(PairOffer, DeviceId)> {
    invite.check_live(now_unix)?;
    let bytes = store
        .get(
            &invite.offer_path(),
            Some(ByteRange::new(0, MAX_OFFER_BYTES)),
        )
        .await
        .map_err(remote_err)?
        .ok_or_else(|| MobileError::NotFound {
            message: "pairing invite not found or already completed".into(),
        })?;
    let offer: PairOffer = open_envelope(OFFER_TAG, invite, &bytes)?;
    let inviter = verify_offer_lineage(invite, &offer, now_unix)?;
    Ok((offer, inviter))
}

/// Inspects a `dbjoin1:` QR invite, verifying TTL, AEAD authenticity, and the
/// inviter's membership lineage back to the `class = 0` recovery root without
/// writing anything to disk or transmitting this device's keys.
pub async fn inspect_invite(qr_payload: &str, now_unix: u64) -> Result<MobilePairPreview> {
    let invite = QrInvite::decode(qr_payload)?;
    invite.check_live(now_unix)?;
    let store = invite.transport.open_store()?;
    let (offer, inviter) = fetch_verified_offer(&store, &invite, now_unix).await?;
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

/// Completes a `dbjoin1:` QR join: verifies inviter lineage, posts single-use
/// `PairJoin` (`create_only = true`), awaits `PairWelcome`, validates the full
/// v2 `Vault` and `EpochGraph` keyring in memory, and only THEN persists to disk.
pub async fn accept_invite(
    engine: &mut Engine,
    qr_payload: &str,
    now_unix: u64,
) -> Result<VaultId> {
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
    let (offer, inviter) = fetch_verified_offer(&store, &invite, now_unix).await?;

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
    match store
        .put(&invite.join_path(), &sealed_join, true)
        .await
        .map_err(remote_err)?
    {
        PutOutcome::Created => {}
        PutOutcome::AlreadyExists => {
            return Err(MobileError::Conflict {
                message: "this pairing QR code was already used; run `deadbolt pair --qr` again"
                    .into(),
            });
        }
    }

    let wait_secs = invite.expires_unix.saturating_sub(now_unix).clamp(2, 45);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let welcome_bytes = loop {
        if let Some(bytes) = store
            .get(
                &invite.welcome_path(),
                Some(ByteRange::new(0, MAX_WELCOME_BYTES)),
            )
            .await
            .map_err(remote_err)?
        {
            break bytes;
        }
        if Instant::now() >= deadline {
            return Err(MobileError::Expired {
                message: "timed out waiting for inviter welcome".into(),
            });
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    };

    let welcome: PairWelcome = open_envelope(WELCOME_TAG, &invite, &welcome_bytes)?;
    if welcome.v != INVITE_VERSION || welcome.vault != invite.vault.to_string() {
        return Err(MobileError::Forbidden {
            message: "welcome envelope does not match offered vault".into(),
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

    // Full in-memory lineage, membership, and epoch keyring verification BEFORE any disk write!
    let mut vault = Vault::open(&keys, frames).map_err(|e| MobileError::Forbidden {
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

    // Persist to disk ONLY after every cryptographic & lineage check succeeded!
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

    cleanup_invite(&store, &invite).await;
    Ok(invite.vault)
}
