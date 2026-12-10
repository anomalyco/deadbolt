//! AEAD-authenticated multi-vault QR device pairing (`dbjoin1:<base64url>`).
//!
//! Shared between `deadbolt-mobile` (joiner) and `deadbolt-cli` (`deadbolt devices add`
//! inviter) so wire envelopes, domain-separated AEAD tags, single-use `.j`
//! burn semantics, per-vault consent signatures, and v2 recovery-lineage
//! verification exist in one place.

mod join;

pub use self::join::inspect_invite;
#[cfg(test)]
pub(crate) use self::join::set_post_verify_pause_ms_for_test;
pub(crate) use self::join::{
    JoinCleanupState, PreparedMultiJoin, commit_accepted_invites, install_accepted_invites,
    prepare_accept_invite,
};

use std::collections::HashSet;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use deadbolt_core::approve::{new_request_id, request_unix_ms, sanitize_untrusted_text};
use deadbolt_core::v2::{
    DeviceKeys, Frame, FrameKind, JoinConsent, KemPublic, LogKind, NONCE_LEN, NetPublic, TAG_LEN,
    aead_open_in_place, aead_seal, padme_pad, padme_unpad,
};
use deadbolt_core::{DeviceId, Signature, Vault, VaultId, valid_name};
use deadbolt_remote::path::area_prefix;
use deadbolt_remote::{Area, ByteRange, ObjStore, PutOutcome};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::remote::{RemoteBackend, remote_err, validate_lan_pair_url};
use crate::types::{MobileError, MobileRemoteConfig, Result};

pub const QR_PREFIX: &str = "dbjoin1:";
pub const INVITE_VERSION: u8 = 2;
pub const INVITE_TTL_SECS: u64 = 300;
pub const MAX_PAIR_VAULTS: usize = 64;
/// Upper bound on raw `dbjoin1:` QR string length accepted before base64 decoding.
pub const MAX_QR_PAYLOAD_BYTES: usize = 8 * 1024;
const INVITE_GC_TTL_MS: u64 = 600_000;
pub(super) const MAX_JOINER_EXCHANGE_SECS: u64 = 90;
pub(super) const CLEANUP_BUDGET: Duration = Duration::from_secs(3);
pub(super) const OFFER_TAG: &[u8] = b"deadbolt/v2 qr pair offer\0";
pub(super) const JOIN_TAG: &[u8] = b"deadbolt/v2 qr pair join\0";
pub(super) const WELCOME_TAG: &[u8] = b"deadbolt/v2 qr pair welcome\0";
pub const MAX_OFFER_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_JOIN_BYTES: u64 = 256 * 1024;
pub const MAX_WELCOME_BYTES: u64 = 64 * 1024 * 1024;

/// The vaults a person picked from an invite: 1..=`MAX_PAIR_VAULTS` ids, no
/// repeats.
pub(crate) fn parse_selected_vaults(selected: &[String]) -> Result<Vec<VaultId>> {
    if selected.is_empty() || selected.len() > MAX_PAIR_VAULTS {
        return Err(MobileError::InvalidInput {
            message: format!("selected_vault_ids must contain 1..={MAX_PAIR_VAULTS} vault ids"),
        });
    }
    let mut seen = HashSet::with_capacity(selected.len());
    let mut vaults = Vec::with_capacity(selected.len());
    for raw in selected {
        let vid = VaultId::from_hex(&raw.trim().to_ascii_lowercase()).ok_or_else(|| {
            MobileError::InvalidInput {
                message: format!("invalid selected vault id {raw:?}"),
            }
        })?;
        if !seen.insert(vid) {
            return Err(MobileError::InvalidInput {
                message: format!("duplicate vault id {vid} in selected_vault_ids"),
            });
        }
        vaults.push(vid);
    }
    Ok(vaults)
}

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

    pub fn label(&self) -> &'static str {
        match self {
            Self::LanHttp { .. } => "Local Wi-Fi",
            Self::Remote { .. } => "Remote",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct WireInvite {
    v: u8,
    vault: String,
    id: String,
    key: Zeroizing<String>,
    exp: u64,
    t: PairTransport,
}

#[derive(Clone)]
pub struct QrInvite {
    pub primary_vault: VaultId,
    pub invite_id: [u8; 16],
    pub key: Zeroizing<[u8; 32]>,
    pub expires_unix: u64,
    pub transport: PairTransport,
}

impl std::fmt::Debug for QrInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrInvite")
            .field("primary_vault", &self.primary_vault)
            .field("fingerprint", &self.fingerprint())
            .field("expires_unix", &self.expires_unix)
            .finish_non_exhaustive()
    }
}

impl QrInvite {
    pub fn generate(
        primary_vault: VaultId,
        transport: PairTransport,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<Self> {
        if let PairTransport::LanHttp { url } = &transport {
            validate_lan_pair_url(url)?;
        }
        let invite_id = new_request_id(now_unix.saturating_mul(1000)).map_err(|e| {
            MobileError::InvalidInput {
                message: e.to_string(),
            }
        })?;
        let key = crate::store::random_key()?;
        Ok(Self {
            primary_vault,
            invite_id,
            key,
            expires_unix: now_unix.saturating_add(ttl_secs.clamp(5, INVITE_TTL_SECS)),
            transport,
        })
    }

    pub fn fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("deadbolt/v2 qr pair fingerprint");
        h.update(self.primary_vault.as_bytes());
        h.update(&self.invite_id);
        h.update(self.key.as_ref());
        let hex = h.finalize().to_hex();
        hex[..8].to_string()
    }

    pub fn encode(&self) -> Result<Zeroizing<String>> {
        let wire = WireInvite {
            v: INVITE_VERSION,
            vault: self.primary_vault.to_string(),
            id: deadbolt_core::hex(&self.invite_id),
            key: Zeroizing::new(BASE64URL_NOPAD.encode(self.key.as_ref())),
            exp: self.expires_unix,
            t: self.transport.clone(),
        };
        let json =
            Zeroizing::new(
                serde_json::to_vec(&wire).map_err(|e| MobileError::InvalidInput {
                    message: e.to_string(),
                })?,
            );
        let encoded_b64 = Zeroizing::new(BASE64URL_NOPAD.encode(&json));
        Ok(Zeroizing::new(format!("{QR_PREFIX}{}", *encoded_b64)))
    }

    pub fn decode(raw: &str) -> Result<Self> {
        if raw.len() > MAX_QR_PAYLOAD_BYTES + 256 {
            return Err(MobileError::InvalidInput {
                message: format!(
                    "pairing QR payload exceeds maximum length of {MAX_QR_PAYLOAD_BYTES} bytes"
                ),
            });
        }
        let trimmed = raw.trim();
        if trimmed.len() > MAX_QR_PAYLOAD_BYTES {
            return Err(MobileError::InvalidInput {
                message: format!(
                    "pairing QR payload exceeds maximum length of {MAX_QR_PAYLOAD_BYTES} bytes"
                ),
            });
        }
        let body = trimmed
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
        let primary_vault =
            VaultId::from_hex(&wire.vault).ok_or_else(|| MobileError::InvalidInput {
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
        if let PairTransport::LanHttp { url } = &wire.t {
            validate_lan_pair_url(url)?;
        }
        Ok(Self {
            primary_vault,
            invite_id,
            key: Zeroizing::new(key_arr),
            expires_unix: wire.exp,
            transport: wire.t,
        })
    }

    pub fn check_live(&self, now_unix: u64) -> Result<()> {
        if now_unix >= self.expires_unix {
            return Err(MobileError::Expired {
                message: "this pairing QR code has expired; show a new one".into(),
            });
        }
        Ok(())
    }

    pub fn offer_path(&self) -> String {
        format!(
            "{}{}.o",
            area_prefix(&self.primary_vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }

    pub fn join_path(&self) -> String {
        format!(
            "{}{}.j",
            area_prefix(&self.primary_vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }

    pub fn welcome_path(&self) -> String {
        format!(
            "{}{}.w",
            area_prefix(&self.primary_vault, Area::Approve),
            deadbolt_core::hex(&self.invite_id)
        )
    }
}

mod b64_vec_bytes {
    use data_encoding::BASE64URL_NOPAD;
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        items: &[Vec<u8>],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(items.iter().map(|b| BASE64URL_NOPAD.encode(b)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<Vec<u8>>, D::Error> {
        struct SeqVisitor;
        impl<'de> Visitor<'de> for SeqVisitor {
            type Value = Vec<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sequence of base64url byte strings")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
                while let Some(s) = seq.next_element::<std::borrow::Cow<'de, str>>()? {
                    let bytes = BASE64URL_NOPAD
                        .decode(s.as_bytes())
                        .map_err(|_| A::Error::custom("invalid base64url byte field"))?;
                    out.push(bytes);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(SeqVisitor)
    }
}

mod b64_opt_named_bytes {
    use std::borrow::Cow;

    use data_encoding::BASE64URL_NOPAD;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        val: &Option<(String, Vec<u8>)>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match val {
            Some((id, bytes)) => {
                let encoded = BASE64URL_NOPAD.encode(bytes);
                Some((id.as_str(), encoded.as_str())).serialize(serializer)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<(String, Vec<u8>)>, D::Error> {
        let opt: Option<(String, Cow<'de, str>)> = Option::deserialize(deserializer)?;
        match opt {
            Some((id, s)) => {
                let bytes = BASE64URL_NOPAD
                    .decode(s.as_bytes())
                    .map_err(|_| D::Error::custom("invalid base64url base_pack bytes"))?;
                Ok(Some((id, bytes)))
            }
            None => Ok(None),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultOffer {
    pub vault: String,
    pub vault_name: String,
    /// Signed `Member` frames from genesis so the joiner verifies inviter
    /// lineage back to this vault's `class = 0` recovery root BEFORE sending consent!
    #[serde(with = "b64_vec_bytes")]
    pub member_frames: Vec<Vec<u8>>,
    pub has_remote: bool,
}

impl VaultOffer {
    pub fn from_vault(vault: &Vault, has_remote: bool) -> Self {
        Self {
            vault: vault.id().to_string(),
            vault_name: vault.name().to_owned(),
            member_frames: vault
                .frames()
                .filter(|f| f.header().kind == FrameKind::Member)
                .map(Frame::encode)
                .collect(),
            has_remote,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairOffer {
    pub v: u8,
    pub inviter: String,
    pub inviter_name: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub vaults: Vec<VaultOffer>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultJoinConsent {
    pub vault: String,
    pub consent: String,
    pub net_proof: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairJoin {
    pub v: u8,
    pub device_id: String,
    pub device_name: String,
    pub kem_pub: String,
    pub net_pub: String,
    pub vault_consents: Vec<VaultJoinConsent>,
}

pub struct ParsedPairJoin {
    pub device_id: DeviceId,
    pub device_name: String,
    pub kem_pub: KemPublic,
    pub net_pub: NetPublic,
    pub vault_consents: Vec<(VaultId, JoinConsent)>,
}

impl PairJoin {
    pub fn parse(&self) -> Result<ParsedPairJoin> {
        if self.v != INVITE_VERSION {
            return Err(MobileError::InvalidInput {
                message: "unsupported PairJoin version".into(),
            });
        }
        if self.vault_consents.is_empty() || self.vault_consents.len() > MAX_PAIR_VAULTS {
            return Err(MobileError::InvalidInput {
                message: format!(
                    "PairJoin must carry 1..={MAX_PAIR_VAULTS} vault consents (got {})",
                    self.vault_consents.len()
                ),
            });
        }
        let device_id =
            DeviceId::from_hex(&self.device_id).ok_or_else(|| MobileError::InvalidInput {
                message: "invalid joiner device id".into(),
            })?;
        fn hex_bytes<const N: usize>(s: &str, label: &str) -> Result<[u8; N]> {
            deadbolt_engine::unhex(s).map_err(|_| MobileError::InvalidInput {
                message: format!("invalid {label}"),
            })
        }
        let kem_pub = KemPublic::from_bytes(hex_bytes(&self.kem_pub, "joiner KEM public key")?);
        let net_pub = NetPublic::from_bytes(hex_bytes(&self.net_pub, "joiner net public key")?);
        let mut seen = HashSet::with_capacity(self.vault_consents.len());
        let mut consents = Vec::with_capacity(self.vault_consents.len());
        for vc in &self.vault_consents {
            let vid = VaultId::from_hex(&vc.vault).ok_or_else(|| MobileError::InvalidInput {
                message: "invalid vault id in PairJoin consent".into(),
            })?;
            if !seen.insert(vid) {
                return Err(MobileError::InvalidInput {
                    message: "duplicate vault id in PairJoin consents".into(),
                });
            }
            let consent = JoinConsent {
                net: net_pub,
                consent: Signature::from_bytes(hex_bytes(&vc.consent, "join consent signature")?),
                net_proof: Signature::from_bytes(hex_bytes(
                    &vc.net_proof,
                    "join net_proof signature",
                )?),
            };
            consents.push((vid, consent));
        }
        let label = sanitize_untrusted_text(&self.device_name, 64);
        Ok(ParsedPairJoin {
            device_id,
            device_name: if label.is_empty() {
                "iPhone".into()
            } else {
                label
            },
            kem_pub,
            net_pub,
            vault_consents: consents,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VaultWelcome {
    pub vault: String,
    pub vault_name: String,
    #[serde(with = "b64_vec_bytes")]
    pub member_frames: Vec<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "b64_opt_named_bytes"
    )]
    pub base_pack: Option<(String, Vec<u8>)>,
    #[serde(with = "b64_vec_bytes")]
    pub tail_frames: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64_vec_bytes")]
    pub proofs: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_config: Option<MobileRemoteConfig>,
}

impl VaultWelcome {
    pub fn from_vault(
        vault: &Vault,
        base_pack: Option<(String, Vec<u8>)>,
        remote_config: Option<MobileRemoteConfig>,
    ) -> Self {
        let frontier = base_pack
            .as_ref()
            .and_then(|_| vault.base().map(|b| &b.meta.frontier));
        let member_frames = vault
            .frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Member)
            .map(Frame::encode)
            .collect();
        let tail_frames = vault
            .frames()
            .filter(|f| {
                let h = f.header();
                h.kind.log_kind() == LogKind::Data
                    && frontier
                        .and_then(|fr| fr.get(&h.author))
                        .is_none_or(|(seq, _)| h.seq > *seq)
            })
            .map(Frame::encode)
            .collect();
        let proofs = vault.proofs().iter().map(|p| p.encode().to_vec()).collect();
        Self {
            vault: vault.id().to_string(),
            vault_name: vault.name().to_owned(),
            member_frames,
            base_pack,
            tail_frames,
            proofs,
            remote_config,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairWelcome {
    pub v: u8,
    pub inviter: String,
    pub inviter_name: String,
    pub vaults: Vec<VaultWelcome>,
}

fn envelope_aad(tag: &[u8], invite: &QrInvite) -> Vec<u8> {
    [tag, invite.primary_vault.as_bytes(), &invite.invite_id].concat()
}

pub(super) fn seal_envelope<T: Serialize>(
    tag: &[u8],
    invite: &QrInvite,
    value: &T,
) -> Result<Vec<u8>> {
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

pub(super) async fn get_capped_object(
    store: &impl ObjStore,
    path: &str,
    cap: u64,
    label: &'static str,
) -> Result<Option<Vec<u8>>> {
    // `ByteRange::new(0, cap)` is inclusive (`0..=cap`, up to `cap + 1` bytes),
    // and we request `cap.saturating_add(1)` so any object exceeding `cap`
    // returns `> cap` bytes and fails explicitly before AEAD verification.
    let Some(bytes) = store
        .get(path, Some(ByteRange::new(0, cap.saturating_add(1))))
        .await
        .map_err(remote_err)?
    else {
        return Ok(None);
    };
    if bytes.len() as u64 > cap {
        return Err(MobileError::InvalidInput {
            message: format!("{label} exceeds maximum size of {cap} bytes"),
        });
    }
    Ok(Some(bytes))
}

fn open_envelope<T: serde::de::DeserializeOwned>(
    tag: &[u8],
    invite: &QrInvite,
    mut sealed: Vec<u8>,
) -> Result<T> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        sealed.zeroize();
        return Err(MobileError::Corrupt {
            message: "truncated pairing envelope".into(),
        });
    }
    let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(&sealed[..NONCE_LEN]) else {
        sealed.zeroize();
        return Err(MobileError::Corrupt {
            message: "invalid pairing nonce".into(),
        });
    };
    sealed.drain(..NONCE_LEN);
    let mut padded = Zeroizing::new(sealed);
    let aad = envelope_aad(tag, invite);
    aead_open_in_place(&invite.key, &nonce, &aad, &mut padded).map_err(|_| {
        MobileError::Forbidden {
            message: "pairing envelope failed authentication (wrong or tampered QR code)".into(),
        }
    })?;
    let json = padme_unpad(&padded).map_err(|_| MobileError::Corrupt {
        message: "invalid pairing padding".into(),
    })?;
    serde_json::from_slice(json).map_err(|_| MobileError::Corrupt {
        message: "malformed pairing JSON".into(),
    })
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedVaultOffer {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub has_remote: bool,
}

pub(super) fn verify_offer_lineage(
    invite: &QrInvite,
    offer: &PairOffer,
    now_unix: u64,
) -> Result<(DeviceId, Vec<VerifiedVaultOffer>)> {
    if offer.v != INVITE_VERSION {
        return Err(MobileError::Forbidden {
            message: "pairing offer version does not match QR invite".into(),
        });
    }
    if offer.vaults.is_empty() || offer.vaults.len() > MAX_PAIR_VAULTS {
        return Err(MobileError::Forbidden {
            message: format!(
                "pairing offer must carry 1..={MAX_PAIR_VAULTS} vaults (got {})",
                offer.vaults.len()
            ),
        });
    }
    if offer.vaults[0].vault != invite.primary_vault.to_string() {
        return Err(MobileError::Forbidden {
            message: "pairing offer primary vault does not match the QR invite".into(),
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

    let probe_keys = DeviceKeys::from_seed(&[0x55; 32]);
    let mut seen = HashSet::with_capacity(offer.vaults.len());
    let mut verified = Vec::with_capacity(offer.vaults.len());

    for vo in &offer.vaults {
        let vid = VaultId::from_hex(&vo.vault).ok_or_else(|| MobileError::Forbidden {
            message: "invalid vault id in pairing offer".into(),
        })?;
        if !seen.insert(vid) {
            return Err(MobileError::Forbidden {
                message: "pairing offer contains duplicate vault ids".into(),
            });
        }
        if !valid_name(&vo.vault_name) {
            return Err(MobileError::InvalidInput {
                message: "pairing offer carries an invalid vault name".into(),
            });
        }
        if vo.member_frames.is_empty() {
            return Err(MobileError::Forbidden {
                message: format!(
                    "pairing offer carries no membership lineage for {}",
                    vo.vault_name
                ),
            });
        }
        let mut decoded = Vec::with_capacity(vo.member_frames.len());
        for raw in &vo.member_frames {
            let frame = Frame::decode(raw).map_err(|e| MobileError::Forbidden {
                message: format!("invalid membership frame in offer: {e}"),
            })?;
            if frame.header().kind != FrameKind::Member || frame.header().vault != vid {
                return Err(MobileError::Forbidden {
                    message: "offer contains non-member or wrong-vault frame".into(),
                });
            }
            decoded.push(frame);
        }
        let vault = Vault::open(&probe_keys, decoded).map_err(|e| MobileError::Forbidden {
            message: format!("inviter membership lineage failed verification: {e}"),
        })?;
        if vault.id() != vid || vault.recovery_root().is_none() || !vault.is_member(&inviter) {
            return Err(MobileError::Forbidden {
                message: "inviter is not an active member of offered vault recovery lineage".into(),
            });
        }
        verified.push(VerifiedVaultOffer {
            vault_id: vid,
            vault_name: vo.vault_name.clone(),
            has_remote: vo.has_remote,
        });
    }

    Ok((inviter, verified))
}

enum OutboundEnvelope {
    Offer,
    Welcome,
}

async fn put_sealed_once<T: Serialize>(
    store: &impl ObjStore,
    kind: OutboundEnvelope,
    invite: &QrInvite,
    val: &T,
) -> Result<()> {
    let (tag, path, cap, label, conflict_msg) = match kind {
        OutboundEnvelope::Offer => (
            OFFER_TAG,
            invite.offer_path(),
            MAX_OFFER_BYTES,
            "pairing offer",
            "pairing offer id collided",
        ),
        OutboundEnvelope::Welcome => (
            WELCOME_TAG,
            invite.welcome_path(),
            MAX_WELCOME_BYTES,
            "pairing welcome",
            "pairing welcome already written",
        ),
    };
    let sealed = seal_envelope(tag, invite, val)?;
    if sealed.len() as u64 > cap {
        return Err(MobileError::InvalidInput {
            message: format!("{label} exceeds maximum size of {cap} bytes"),
        });
    }
    match store.put(&path, &sealed, true).await.map_err(remote_err)? {
        PutOutcome::Created => Ok(()),
        PutOutcome::AlreadyExists => Err(MobileError::Conflict {
            message: conflict_msg.into(),
        }),
    }
}

pub async fn publish_offer(
    store: &impl ObjStore,
    invite: &QrInvite,
    offer: &PairOffer,
) -> Result<()> {
    put_sealed_once(store, OutboundEnvelope::Offer, invite, offer).await
}

pub async fn fetch_join(store: &impl ObjStore, invite: &QrInvite) -> Result<Option<PairJoin>> {
    let Some(bytes) =
        get_capped_object(store, &invite.join_path(), MAX_JOIN_BYTES, "pairing join").await?
    else {
        return Ok(None);
    };
    open_envelope(JOIN_TAG, invite, bytes).map(Some)
}

pub async fn publish_welcome(
    store: &impl ObjStore,
    invite: &QrInvite,
    welcome: &PairWelcome,
) -> Result<()> {
    put_sealed_once(store, OutboundEnvelope::Welcome, invite, welcome).await
}

pub async fn cleanup_invite(store: &impl ObjStore, invite: &QrInvite) {
    for path in [
        invite.offer_path(),
        invite.join_path(),
        invite.welcome_path(),
    ] {
        drop(tokio::time::timeout(CLEANUP_BUDGET, store.delete(&path)).await);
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
