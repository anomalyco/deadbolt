//! FFI-clean value types and structured errors for `deadbolt-mobile`.
//! Every type containing secret material redacts values in `Debug`.

use std::fmt;

use serde::{Deserialize, Serialize};

pub type Result<T, E = MobileError> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "ffi", derive(uniffi::Error))]
pub enum MobileError {
    #[error("session is locked")]
    Locked,
    #[error("device store is not initialized")]
    NotInitialized,
    #[error("device store is already initialized")]
    AlreadyInitialized,
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("biometric unlock is not enrolled or its key was rejected")]
    InvalidBiometric,
    #[error("user verification is required to approve this request")]
    VerificationRequired,
    #[error("{message}")]
    NotFound { message: String },
    #[error("{message}")]
    InvalidInput { message: String },
    #[error("{message}")]
    Forbidden { message: String },
    #[error("{message}")]
    Conflict { message: String },
    #[error("{message}")]
    Expired { message: String },
    #[error("{message}")]
    Network { message: String },
    #[error("{message}")]
    Corrupt { message: String },
    #[error("{message}")]
    Io { message: String },
}

impl MobileError {
    pub(crate) fn from_anyhow(err: anyhow::Error) -> Self {
        use deadbolt_proto::daemon::ErrorCode;
        match deadbolt_engine::code(&err) {
            Some(ErrorCode::Locked) => Self::Locked,
            Some(ErrorCode::NotInitialized) => Self::NotInitialized,
            Some(ErrorCode::NotFound) => Self::NotFound {
                message: err.to_string(),
            },
            Some(ErrorCode::WrongPassphrase) => Self::WrongPassphrase,
            Some(ErrorCode::Forbidden | ErrorCode::Denied) => Self::Forbidden {
                message: err.to_string(),
            },
            Some(ErrorCode::Exists) => Self::Conflict {
                message: err.to_string(),
            },
            _ => {
                let message = format!("{err:#}");
                if message.starts_with("no item matches")
                    || message.starts_with("no deleted item matches")
                    || message.starts_with("no vault named")
                    || message.starts_with("no device ")
                {
                    Self::NotFound { message }
                } else {
                    Self::InvalidInput { message }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePassphraseCheck {
    pub valid: bool,
    pub score: u8,
    pub summary: String,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileBiometricEnrollment {
    /// Monotonic slot generation to pass to `commit_biometric` / `rollback_biometric`.
    pub slot_id: u64,
    /// Fresh 32-byte wrapping key to store in iOS Keychain under `.biometryCurrentSet`.
    pub wrapping_key: Vec<u8>,
    pub token: Vec<u8>,
}

impl fmt::Debug for MobileBiometricEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileBiometricEnrollment")
            .field("slot_id", &self.slot_id)
            .field("wrapping_key", &"<redacted>")
            .field("token_len", &self.token.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileVaultInfo {
    pub id: String,
    pub name: String,
    /// Full path to `<data_dir>/v/<vault_id>` for `ViewerHandle::open`.
    pub vault_dir: String,
    pub is_default: bool,
    pub members: u32,
    pub is_member: bool,
    pub generation: Option<u64>,
    pub has_remote: bool,
    pub parked_reasons: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileVaultCreated {
    pub vault: MobileVaultInfo,
    /// 24-word recovery kit; display once and never persist in plaintext.
    pub recovery_kit: String,
}

impl fmt::Debug for MobileVaultCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileVaultCreated")
            .field("vault", &self.vault)
            .field("recovery_kit", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileDeviceInfo {
    pub id: String,
    pub name: Option<String>,
    pub is_this_device: bool,
    pub last_seen: Option<u64>,
}

/// State of the direct (iroh) network for the unlocked session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileNetworkStatus {
    pub running: bool,
    pub endpoint_id: Option<String>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub connected_peers: u32,
    pub known_peers: u32,
    pub pending_approvals: u32,
    /// Inbound P2P entries committed since the last `sync_peers()` drain
    /// (reset by `sync_peers` and `lock`). A non-zero value means a live
    /// push already landed, so a UI can reload from `network_status()`
    /// without dialing peers.
    pub pending_received: u64,
    /// Monotonic sequence counter of inbound P2P entries committed since
    /// unlock (reset by `lock`). It only ever advances, so a UI comparing
    /// it against the previous value detects live pushes even after
    /// `sync_peers()` drained `pending_received`.
    pub received_seq: u64,
}

/// Outcome of one peer-to-peer sync attempt in `sync_peers`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePeerSyncResult {
    pub device_id: String,
    pub device_name: Option<String>,
    pub sent: u32,
    pub received: u32,
    pub error: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileField {
    pub name: String,
    pub kind: String,
    pub value: String,
}

impl fmt::Debug for MobileField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = if matches!(self.kind.as_str(), "secret" | "otp" | "file")
            || self.name == "private-key"
        {
            "<redacted>"
        } else {
            self.value.as_str()
        };
        f.debug_struct("MobileField")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &shown)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileFieldInput {
    pub name: String,
    pub value: String,
    #[cfg_attr(feature = "ffi", uniffi(default = None))]
    pub kind: Option<String>,
}

impl fmt::Debug for MobileFieldInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileFieldInput")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileItemSummary {
    pub id: String,
    pub short_id: String,
    pub vault_id: String,
    pub kind: String,
    pub label: String,
    pub detail: Option<String>,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub deleted_at: Option<u64>,
    pub has_totp: bool,
    pub unconfirmed: bool,
    pub rp_unknown: bool,
}

/// Public-only AutoFill identity metadata for `ASCredentialIdentityStore`
/// (never carries passwords, TOTP secrets, or passkey private keys).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileAutofillIdentity {
    pub vault_id: String,
    pub item_id: String,
    pub kind: String,
    pub title: String,
    pub username: Option<String>,
    pub urls: Vec<String>,
    pub has_totp: bool,
    pub rp_id: Option<String>,
    pub credential_id: Option<Vec<u8>>,
    pub user_handle: Option<Vec<u8>>,
    #[cfg_attr(feature = "ffi", uniffi(default = true))]
    pub has_password: bool,
    #[cfg_attr(feature = "ffi", uniffi(default = []))]
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileItemDetail {
    pub id: String,
    pub short_id: String,
    pub vault_id: String,
    pub kind: String,
    pub name: Option<String>,
    pub label: String,
    pub detail: Option<String>,
    pub fields: Vec<MobileField>,
    pub favorite: bool,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub password_changed: Option<String>,
    pub deleted_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileTagCount {
    pub tag: String,
    pub count: u32,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileTotp {
    pub code: String,
    pub period: u32,
    pub valid_until: u64,
    pub remaining_ms: u64,
}

impl fmt::Debug for MobileTotp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileTotp")
            .field("code", &"<redacted>")
            .field("period", &self.period)
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileFieldSchema {
    pub name: String,
    pub kind: String,
    pub required: bool,
    pub multiline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileItemSchema {
    pub kind: String,
    pub singular: String,
    pub plural: String,
    pub primary_field: Option<String>,
    pub fields: Vec<MobileFieldSchema>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileSshGenerated {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
    pub comment: Option<String>,
}

impl fmt::Debug for MobileSshGenerated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileSshGenerated")
            .field("public_key", &self.public_key)
            .field("fingerprint", &self.fingerprint)
            .field("comment", &self.comment)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum MobileRemoteConfig {
    S3 {
        endpoint: String,
        bucket: String,
        region: String,
        prefix: String,
        path_style: bool,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    },
    Webdav {
        url: String,
        username: Option<String>,
        password: Option<String>,
    },
}

impl fmt::Debug for MobileRemoteConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::S3 {
                endpoint,
                bucket,
                region,
                prefix,
                ..
            } => f
                .debug_struct("S3")
                .field("endpoint", endpoint)
                .field("bucket", bucket)
                .field("region", region)
                .field("prefix", prefix)
                .finish_non_exhaustive(),
            Self::Webdav { url, username, .. } => f
                .debug_struct("Webdav")
                .field("url", url)
                .field("username", username)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileRemoteInfo {
    pub vault_id: String,
    pub kind: String,
    pub url: String,
    pub bucket: Option<String>,
    pub region: Option<String>,
    pub prefix: String,
    pub username: Option<String>,
    pub has_credentials: bool,
    pub path_style: bool,
    pub has_session_token: bool,
    pub anchored_streams: u32,
    pub last_sync: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileRepackResult {
    pub vault_id: String,
    pub vault_dir: String,
    pub generation: u64,
    pub item_count: u64,
    pub expires_unix: u64,
    pub drained_outbox: u32,
    pub rejected_outbox: u32,
    /// 173-byte `ViewerKeyBundle` to save in shared Keychain for `DeadboltAutoFill`.
    pub bundle: Vec<u8>,
}

impl fmt::Debug for MobileRepackResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileRepackResult")
            .field("vault_id", &self.vault_id)
            .field("vault_dir", &self.vault_dir)
            .field("generation", &self.generation)
            .field("item_count", &self.item_count)
            .field("expires_unix", &self.expires_unix)
            .field("drained_outbox", &self.drained_outbox)
            .field("rejected_outbox", &self.rejected_outbox)
            .field("bundle", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileSyncReport {
    pub vault_id: String,
    pub drained_outbox: u32,
    pub rejected_outbox: u32,
    pub pulled: u32,
    pub pushed: u32,
    pub checkpoints: u32,
    pub collected: u32,
    pub self_rolled_back: bool,
    pub anomalies: Vec<String>,
    pub repack: Option<MobileRepackResult>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileHealthCounts {
    pub risk_items: u32,
    pub breached: u32,
    pub site_breach: u32,
    pub reused: u32,
    pub weak: u32,
    pub missing_two_factor: u32,
    pub passkeys_available: u32,
    pub ignored: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileHealthFinding {
    pub kind: String,
    pub summary: String,
    pub is_risk: bool,
    pub doc_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileHealthItem {
    pub vault_id: String,
    pub vault_name: String,
    pub item_id: String,
    pub kind: String,
    pub label: String,
    pub detail: Option<String>,
    pub site_url: Option<String>,
    pub change_url: Option<String>,
    pub password_changed: Option<String>,
    pub risk: Option<String>,
    pub findings: Vec<MobileHealthFinding>,
    pub ignored: Vec<MobileHealthFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileHealthReport {
    pub vault_id: Option<String>,
    pub counts: MobileHealthCounts,
    pub items: Vec<MobileHealthItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePairVaultPreview {
    pub vault_id: String,
    pub name: String,
    pub already_joined: bool,
    pub has_remote: bool,
}

/// What a join on a device that isn't set up yet brought: the vaults waiting
/// in memory for this device's passphrase, and the device that sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePendingJoinInfo {
    pub vaults: Vec<String>,
    pub inviter_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePairPreview {
    pub vaults: Vec<MobilePairVaultPreview>,
    pub inviter_device: String,
    pub inviter_name: String,
    /// 8-character hex fingerprint of the invite for visual out-of-band confirmation.
    pub fingerprint: String,
    pub expires_unix: u64,
    /// `"Local Wi-Fi"` or `"Remote"`.
    pub transport: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileApprovalCandidate {
    pub vault_id: String,
    pub vault_name: String,
    pub item_id: String,
    pub field: String,
    pub title: String,
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobileApprovalChoice {
    pub vault_id: String,
    pub item_id: String,
    pub field: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct MobilePendingApproval {
    /// 32 lowercase hex digits (`req_id`).
    pub req_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub origin_device_id: String,
    /// Verified device name from vault membership / DeviceCard.
    pub origin_device_name: String,
    pub caller: String,
    /// Verified canonical destination host(s).
    pub destination: String,
    pub carried: String,
    /// Untrusted caller-supplied command string, stripped of control/bidi chars.
    pub command: String,
    /// Untrusted caller-supplied purpose string, stripped of control/bidi chars.
    pub purpose: String,
    pub is_fuzzy: bool,
    pub candidates: Vec<MobileApprovalCandidate>,
    pub exact_items: Vec<MobileApprovalCandidate>,
    pub issued_unix: u64,
    pub expires_unix: u64,
    /// Request arrived over `deadbolt/approve/1` rather than a mailbox.
    #[cfg_attr(feature = "ffi", uniffi(default = false))]
    pub via_p2p: bool,
}
