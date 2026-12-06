//! Ephemeral, request-bound approvals shared by desktop and mobile hosts.
//!
//! Signatures authenticate keys, not membership. Hosts MUST check both signers
//! against the vault's current recovery-lineage membership at display and settle
//! time, require user verification before signing a remote decision, and consume
//! each request only once. Nothing here belongs in the durable vault log.
mod rank;
mod text;
mod wire;
pub use rank::{CandidateSummary, RankedCandidate, rank_candidates};
pub use text::{
    CanonicalDestination, display_destination_host, is_unsafe_display_char, parse_destination,
    parse_destinations, sanitize_untrusted_text,
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{DeviceId, DeviceSecret, ItemId, Signature, VaultId, v2};

pub const VERSION: u8 = 1;
pub const DEFAULT_TTL_SECS: u64 = 90;
pub const MAX_TTL_SECS: u64 = 300;
/// Maximum clock-skew leeway on `issued_unix` / `decided_unix` lower bounds;
/// `expires_unix` remains a hard upper deadline.
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;
pub const MAX_SPECS: usize = 32;
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Every decision, including denial, occupies this same plaintext bucket.
pub const DECISION_JSON_BYTES: usize = 64 * 1024;
pub const SEALED_DECISION_BYTES: usize = 80 + 24 + 64 * 1024 + 16;

/// UTF-8 byte caps on request text fields. Hosts truncate on char boundaries
/// with [`truncate_utf8`] before signing so non-ASCII text never fails validation.
pub const MAX_DESTINATION_BYTES: usize = 2048;
pub const MAX_CARRIED_BYTES: usize = 256;
pub const MAX_COMMAND_BYTES: usize = 4096;
pub const MAX_CALLER_BYTES: usize = 256;
pub const MAX_PURPOSE_BYTES: usize = 1024;
/// Caps on reference components (`vault`, `item`) and field names.
pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_FIELD_BYTES: usize = 128;
pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_KIND_BYTES: usize = 64;
/// Cap on an approved grant's display title.
pub const MAX_TITLE_BYTES: usize = 256;

pub const REQUEST_TAG: &[u8] = b"deadbolt/v2 approve request\0";
pub const RESPONSE_TAG: &[u8] = b"deadbolt/v2 approve response\0";
pub const DECISION_TAG: &[u8] = b"deadbolt/v2 approve decision\0";
pub const WITHDRAW_TAG: &[u8] = b"deadbolt/v2 approve withdraw\0";

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("invalid approval envelope")]
    Invalid,
    #[error("approval is not currently valid")]
    Expired,
    #[error("invalid approval signature")]
    Signature,
    #[error("a device cannot approve its own request")]
    SelfApproval,
    #[error("approval exceeds its size limit")]
    TooLarge,
    #[error(transparent)]
    Crypto(#[from] v2::CryptoError),
    #[error("invalid approval encoding")]
    Encoding(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AskTargetSpec {
    Exact {
        vault: Option<String>,
        item: String,
        field: String,
    },
    Fuzzy {
        query: String,
        destination_host: String,
        kind_hint: Option<String>,
        field_hint: Option<String>,
    },
}

impl AskTargetSpec {
    /// Checks every component is non-blank, within its byte cap and free of
    /// control/format characters.
    pub fn validate(&self) -> Result<(), ApprovalError> {
        let optional = |v: &Option<String>, n| v.as_ref().is_none_or(|s| valid_text(s, n, false));
        let ok = match self {
            Self::Exact { vault, item, field } => {
                optional(vault, MAX_NAME_BYTES)
                    && valid_text(item, MAX_NAME_BYTES, false)
                    && valid_text(field, MAX_FIELD_BYTES, false)
            }
            Self::Fuzzy {
                query,
                destination_host,
                kind_hint,
                field_hint,
            } => {
                valid_text(query, MAX_QUERY_BYTES, false)
                    && valid_text(destination_host, 253, false)
                    && optional(kind_hint, MAX_KIND_BYTES)
                    && optional(field_hint, MAX_FIELD_BYTES)
            }
        };
        ok.then_some(()).ok_or(ApprovalError::Invalid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub version: u8,
    #[serde(with = "wire::bytes16")]
    pub req_id: [u8; 16],
    #[serde(with = "wire::optional_vault")]
    pub vault_hint: Option<VaultId>,
    pub specs: Vec<AskTargetSpec>,
    pub destination: String,
    pub carried: String,
    pub command: String,
    pub caller: String,
    pub purpose: String,
    #[serde(with = "wire::device")]
    pub origin_device: DeviceId,
    #[serde(with = "wire::bytes32")]
    pub req_kem_pk: [u8; 32],
    pub issued_unix: u64,
    pub expires_unix: u64,
}

impl ApprovalRequest {
    pub fn validate(&self) -> Result<(), ApprovalError> {
        if self.version != VERSION
            || self.specs.is_empty()
            || self.specs.len() > MAX_SPECS
            || self.specs.iter().any(|s| s.validate().is_err())
            || !valid_text(&self.destination, MAX_DESTINATION_BYTES, false)
            || !valid_text(&self.carried, MAX_CARRIED_BYTES, true)
            || !valid_text(&self.command, MAX_COMMAND_BYTES, true)
            || !valid_text(&self.caller, MAX_CALLER_BYTES, false)
            || !valid_text(&self.purpose, MAX_PURPOSE_BYTES, true)
            || self.req_kem_pk == [0; 32]
            || request_unix_ms(&self.req_id) / 1000 != self.issued_unix
            || self.expires_unix <= self.issued_unix
            || self.expires_unix - self.issued_unix > MAX_TTL_SECS
        {
            return Err(ApprovalError::Invalid);
        }
        let dests = parse_destinations(&self.destination)?;
        let any_fuzzy = self
            .specs
            .iter()
            .any(|s| matches!(s, AskTargetSpec::Fuzzy { .. }));
        if any_fuzzy {
            if self.specs.len() != 1 || dests.len() != 1 {
                return Err(ApprovalError::Invalid);
            }
            if let AskTargetSpec::Fuzzy {
                destination_host, ..
            } = &self.specs[0]
                && destination_host != &dests[0].host
            {
                return Err(ApprovalError::Invalid);
            }
        }
        if self.canonical_bytes().len() > MAX_REQUEST_BYTES {
            return Err(ApprovalError::TooLarge);
        }
        Ok(())
    }

    pub fn validate_at(&self, now_unix: u64) -> Result<(), ApprovalError> {
        self.validate()?;
        if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < self.issued_unix
            || now_unix >= self.expires_unix
        {
            return Err(ApprovalError::Expired);
        }
        Ok(())
    }

    /// Struct field order, fixed numeric types, hex IDs and no maps define canonical JSON.
    #[expect(
        clippy::expect_used,
        reason = "ApprovalRequest contains only fixed-order primitive, string and hex fields"
    )]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("ApprovalRequest serializes")
    }

    pub fn request_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.canonical_bytes()).as_bytes()
    }

    pub fn sign(self, signer: &DeviceSecret) -> Result<SignedRequest, ApprovalError> {
        if self.origin_device != signer.device_id() {
            return Err(ApprovalError::Signature);
        }
        self.validate()?;
        let signature = v2::sign(signer, &message(REQUEST_TAG, &self.canonical_bytes()));
        Ok(SignedRequest {
            request: self,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    pub request: ApprovalRequest,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

impl SignedRequest {
    pub fn verify(&self, now_unix: u64) -> Result<&ApprovalRequest, ApprovalError> {
        self.request.validate_at(now_unix)?;
        if !v2::verify_strict(
            &self.request.origin_device,
            &message(REQUEST_TAG, &self.request.canonical_bytes()),
            &self.signature,
        ) {
            return Err(ApprovalError::Signature);
        }
        Ok(&self.request)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ApprovalError> {
        self.request.validate()?;
        bounded_encode(self, MAX_REQUEST_BYTES + 512)
    }

    pub fn decode(bytes: &[u8], now_unix: u64) -> Result<Self, ApprovalError> {
        let value: Self = bounded_decode(bytes, MAX_REQUEST_BYTES + 512)?;
        value.verify(now_unix)?;
        Ok(value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedGrant {
    #[serde(with = "wire::vault")]
    pub vault: VaultId,
    #[serde(with = "wire::item")]
    pub item: ItemId,
    pub field: String,
    pub title: String,
    #[serde(with = "secret_text")]
    pub secret: Zeroizing<String>,
}

impl std::fmt::Debug for ApprovedGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedGrant")
            .field("vault", &self.vault)
            .field("item", &self.item)
            .field("field", &self.field)
            .field("title", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecisionPayload {
    Allow {
        lease: bool,
        grants: Vec<ApprovedGrant>,
    },
    Deny,
}

impl DecisionPayload {
    fn validate(&self, request: &ApprovalRequest) -> Result<(), ApprovalError> {
        if let Self::Allow { grants, .. } = self {
            if grants.len() != request.specs.len()
                || grants.iter().any(|g| {
                    !valid_text(&g.field, MAX_FIELD_BYTES, false)
                        || !valid_text(&g.title, MAX_TITLE_BYTES, false)
                        || g.secret.is_empty()
                        || g.secret.len() > 4096
                        || request.vault_hint.is_some_and(|v| v != g.vault)
                })
            {
                return Err(ApprovalError::Invalid);
            }
            for (spec, grant) in request.specs.iter().zip(grants) {
                // Names are metadata: hosts must additionally resolve exact names
                // against verified local vault/item identities at settle time.
                let field = match spec {
                    AskTargetSpec::Exact { field, .. } => Some(field),
                    AskTargetSpec::Fuzzy { field_hint, .. } => field_hint.as_ref(),
                };
                if field.is_some_and(|f| f != &grant.field) {
                    return Err(ApprovalError::Invalid);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalResponse {
    pub version: u8,
    #[serde(with = "wire::bytes32")]
    pub req_hash: [u8; 32],
    #[serde(with = "wire::device")]
    pub approver_device: DeviceId,
    pub decided_unix: u64,
    #[serde(with = "wire::base64url")]
    pub sealed_decision: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedResponse {
    pub response: ApprovalResponse,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

impl SignedResponse {
    /// The host must have completed fresh user verification before calling this.
    pub fn seal(
        request: &ApprovalRequest,
        decision: &DecisionPayload,
        signer: &DeviceSecret,
        now_unix: u64,
    ) -> Result<Self, ApprovalError> {
        request.validate_at(now_unix)?;
        if signer.device_id() == request.origin_device {
            return Err(ApprovalError::SelfApproval);
        }
        decision.validate(request)?;
        let req_hash = request.request_hash();
        let approver_device = signer.device_id();
        let aad = decision_aad(&req_hash, &approver_device);
        // Trailing whitespace is legal JSON. Space-filling every decision to one
        // fixed bucket makes Allow and Deny (and every secret length) seal to the
        // same ciphertext size, so no further length padding is needed.
        let mut json = Zeroizing::new(serde_json::to_vec(decision)?);
        if json.len() > DECISION_JSON_BYTES {
            return Err(ApprovalError::TooLarge);
        }
        json.resize(DECISION_JSON_BYTES, b' ');
        let key = v2::EpochKey::generate()?;
        let wrapped = v2::wrap_epoch_key(
            v2::SUITE_X25519_WRAP,
            &v2::KemPublic::from_bytes(request.req_kem_pk),
            DECISION_TAG,
            &aad,
            &key,
        )?;
        let (nonce, ciphertext) = v2::aead_seal(key.as_bytes(), &aad, &json)?;
        let mut sealed_decision = Vec::with_capacity(SEALED_DECISION_BYTES);
        sealed_decision.extend_from_slice(&wrapped);
        sealed_decision.extend_from_slice(&nonce);
        sealed_decision.extend_from_slice(&ciphertext);
        let response = ApprovalResponse {
            version: VERSION,
            req_hash,
            approver_device,
            decided_unix: now_unix,
            sealed_decision,
        };
        let signature = v2::sign(
            signer,
            &message(RESPONSE_TAG, &serde_json::to_vec(&response)?),
        );
        Ok(Self {
            response,
            signature,
        })
    }

    pub fn verify(&self, request: &ApprovalRequest, now_unix: u64) -> Result<(), ApprovalError> {
        request.validate_at(now_unix)?;
        let r = &self.response;
        if r.approver_device == request.origin_device {
            return Err(ApprovalError::SelfApproval);
        }
        if r.version != VERSION
            || r.req_hash != request.request_hash()
            || r.decided_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < request.issued_unix
            || r.decided_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS)
            || r.decided_unix >= request.expires_unix
            || r.sealed_decision.len() != SEALED_DECISION_BYTES
        {
            return Err(ApprovalError::Invalid);
        }
        verify(&r.approver_device, RESPONSE_TAG, r, &self.signature)
    }

    pub fn open(
        &self,
        request: &ApprovalRequest,
        recipient: &v2::KemSecret,
        now_unix: u64,
    ) -> Result<DecisionPayload, ApprovalError> {
        self.verify(request, now_unix)?;
        if recipient.public_key().as_bytes() != &request.req_kem_pk {
            return Err(ApprovalError::Invalid);
        }
        let r = &self.response;
        let aad = decision_aad(&r.req_hash, &r.approver_device);
        let wrapped = r.sealed_decision[..80]
            .try_into()
            .map_err(|_| ApprovalError::Invalid)?;
        let nonce = r.sealed_decision[80..104]
            .try_into()
            .map_err(|_| ApprovalError::Invalid)?;
        let key = v2::unwrap_epoch_key(
            v2::SUITE_X25519_WRAP,
            recipient,
            DECISION_TAG,
            &aad,
            wrapped,
        )?;
        let json = Zeroizing::new(v2::aead_open(
            key.as_bytes(),
            nonce,
            &aad,
            &r.sealed_decision[104..],
        )?);
        if json.len() != DECISION_JSON_BYTES {
            return Err(ApprovalError::Invalid);
        }
        let decision: DecisionPayload = serde_json::from_slice(&json)?;
        decision.validate(request)?;
        Ok(decision)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ApprovalError> {
        bounded_encode(self, MAX_RESPONSE_BYTES)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ApprovalError> {
        bounded_decode(bytes, MAX_RESPONSE_BYTES)
    }
}

/// Base64url-encoded sealed decision plus fixed envelope metadata.
pub const MAX_RESPONSE_BYTES: usize = (SEALED_DECISION_BYTES * 4).div_ceil(3) + 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawReason {
    Settled,
    Cancelled,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalWithdraw {
    pub version: u8,
    #[serde(with = "wire::bytes32")]
    pub req_hash: [u8; 32],
    #[serde(with = "wire::device")]
    pub origin_device: DeviceId,
    pub reason: WithdrawReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWithdraw {
    pub withdraw: ApprovalWithdraw,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

impl SignedWithdraw {
    pub fn sign(
        request: &ApprovalRequest,
        reason: WithdrawReason,
        signer: &DeviceSecret,
    ) -> Result<Self, ApprovalError> {
        request.validate()?;
        if request.origin_device != signer.device_id() {
            return Err(ApprovalError::Signature);
        }
        let withdraw = ApprovalWithdraw {
            version: VERSION,
            req_hash: request.request_hash(),
            origin_device: signer.device_id(),
            reason,
        };
        let signature = v2::sign(
            signer,
            &message(WITHDRAW_TAG, &serde_json::to_vec(&withdraw)?),
        );
        Ok(Self {
            withdraw,
            signature,
        })
    }

    pub fn verify(&self, request: &ApprovalRequest) -> Result<(), ApprovalError> {
        request.validate()?;
        if self.withdraw.version != VERSION
            || self.withdraw.req_hash != request.request_hash()
            || self.withdraw.origin_device != request.origin_device
        {
            return Err(ApprovalError::Invalid);
        }
        verify(
            &request.origin_device,
            WITHDRAW_TAG,
            &self.withdraw,
            &self.signature,
        )
    }
}

/// A mailbox only uses one unambiguous clean-tip epoch. A parked or
/// unresolved vault cannot publish approval requests.
pub fn mailbox_epoch_key(vault: &crate::Vault) -> Option<v2::EpochKey> {
    if !vault.parked().is_empty() {
        return None;
    }
    let graph = v2::EpochGraph::build(vault.id(), vault.frames(), vault.membership());
    let tips = graph.clean_tips(vault.membership());
    let [tip] = tips.as_slice() else {
        return None;
    };
    vault.epoch_key(tip).cloned()
}

/// Timestamp prefix plus 80 random bits; callers supply wall-clock time.
pub fn new_request_id(now_unix_ms: u64) -> Result<[u8; 16], ApprovalError> {
    if now_unix_ms >= 1 << 48 {
        return Err(ApprovalError::Invalid);
    }
    let mut id = [0; 16];
    crate::rng::fill(&mut id).map_err(|_| v2::CryptoError::Rng)?;
    id[..6].copy_from_slice(&now_unix_ms.to_be_bytes()[2..]);
    Ok(id)
}

pub fn request_unix_ms(id: &[u8; 16]) -> u64 {
    let mut bytes = [0; 8];
    bytes[2..].copy_from_slice(&id[..6]);
    u64::from_be_bytes(bytes)
}

/// True when `s` fits `max_bytes` of UTF-8, has no control/format characters,
/// and is non-blank unless `empty` allows it.
pub fn valid_text(s: &str, max_bytes: usize, empty: bool) -> bool {
    (empty || !s.trim().is_empty())
        && s.len() <= max_bytes
        && !s.chars().any(is_unsafe_display_char)
}

/// The longest prefix of `s` within `max_bytes` that ends on a char boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn message(tag: &[u8], bytes: &[u8]) -> Vec<u8> {
    [tag, bytes].concat()
}

fn decision_aad(hash: &[u8; 32], device: &DeviceId) -> Vec<u8> {
    [DECISION_TAG, hash, device.as_bytes()].concat()
}

fn verify<T: Serialize>(
    device: &DeviceId,
    tag: &[u8],
    value: &T,
    signature: &Signature,
) -> Result<(), ApprovalError> {
    if !v2::verify_strict(
        device,
        &message(tag, &serde_json::to_vec(value)?),
        signature,
    ) {
        return Err(ApprovalError::Signature);
    }
    Ok(())
}

fn bounded_encode<T: Serialize>(value: &T, cap: usize) -> Result<Vec<u8>, ApprovalError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > cap {
        return Err(ApprovalError::TooLarge);
    }
    Ok(bytes)
}

fn bounded_decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    cap: usize,
) -> Result<T, ApprovalError> {
    if bytes.len() > cap {
        return Err(ApprovalError::TooLarge);
    }
    Ok(serde_json::from_slice(bytes)?)
}

mod secret_text {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        s: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests;
