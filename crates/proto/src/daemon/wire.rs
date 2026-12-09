//! The line itself: what the daemon streams back, and the `Secret` carried
//! on it.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use ts_rs::TS;
use zeroize::Zeroizing;

use super::{
    ActivityEntry, AskPrompt, Code, DeviceInfo, FormCard, FormIdentity, FormKind, HealthReport,
    ImportReport, ItemInfo, LoginRef, OneTimeCodeIdentity, PasskeyIdentity, PasswordIdentity,
    PeerSync, RemoteInfo, RemoteReport, ResolvedSecret, SendInfo, SenderInfo, SiteLogin,
    SitePasskey, SiteStatus, SiteValues, Status, TagCount, VaultInfo, VaultState,
};

/// A secret on the wire: wiped on drop; Debug leaves it out. A newtype, so
/// its JSON is the string itself.
#[derive(Clone, Serialize, Deserialize, TS)]
pub struct Secret(#[ts(as = "String")] Zeroizing<String>);

impl PartialEq for Secret {
    /// Constant-time in the values' bytes, never short-circuiting on the
    /// first difference: a caller comparing a typed password with a saved
    /// one must not leak how much of it matches.
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for Secret {}

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The value, still wiped when dropped.
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<Zeroizing<String>> for Secret {
    fn from(value: Zeroizing<String>) -> Self {
        Self(value)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Message {
    Event {
        event: Event,
    },
    /// Streamed by `watch`.
    Change {
        #[serde(flatten)]
        change: Change,
    },
    Ok {
        reply: Reply,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// What changed in the daemon. Vaults are named by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case")]
pub enum Change {
    /// The first change: the stream is live. Fetch what you show now.
    Watching,
    Locked,
    Unlocked,
    /// The vault list changed: a vault was created, joined or renamed, its
    /// members changed, or the default moved.
    Vaults,
    /// Items in `vault` changed, written here or received by sync.
    Items {
        vault: String,
    },
    /// Devices were added to or removed from `vault`.
    Devices {
        vault: String,
    },
    /// New Activity entries were recorded.
    Activity,
    /// Password health findings or breach-check state changed.
    Health,
    /// Whether a newer Deadbolt is available changed: fetch the status.
    Update,
    /// The computer's screen unlocked (macOS), so a focused locked app window
    /// can auto-prompt or auto-unseal quick unlock.
    ScreenUnlocked,
    /// Changes were dropped because the watcher fell behind. Fetch everything.
    Resync,
    /// The daemon is stopping, which locks the store. The stream ends.
    Stopping,
    /// Only to an app watcher: another launch asked for the window. Show
    /// and focus it, with `token` for the compositor when there is one.
    Activate {
        token: Option<String>,
    },
    /// Only to an app watcher: a pending `deadbolt ask` waiting for approval.
    Ask {
        prompt: Box<AskPrompt>,
    },
    /// Only to an app watcher: the pending `ask` ended (answered, timed out,
    /// auto-approved after unlock, or caller disconnected).
    AskGone {
        id: String,
    },
    /// Only to a browser watcher (`browser-watch`): a step of an agent's
    /// sign-in (`browser-fill`).
    BrowserLogin {
        login: crate::daemon::BrowserLogin,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The request needs the store unlocked.
    Locked,
    /// No device is set up yet.
    NotInitialized,
    /// The item a request names doesn't exist.
    NotFound,
    /// The login a request names isn't saved for the site it names.
    DomainMismatch,
    /// A passkey the registration excludes is already saved for the site.
    Exists,
    /// The request's protocol version is not supported.
    Version,
    /// A site's rules allow only weak generated passwords.
    Weak,
    /// A passkey ceremony's passphrase was wrong (or a tampered store is
    /// indistinguishable from one).
    WrongPassphrase,
    /// The caller may not do this here: a command the socket or the
    /// caller's class doesn't allow.
    Forbidden,
    /// Too many requests from this client; try again shortly.
    RateLimited,
    /// Silent AutoFill (`interactive: false`) needs user interaction (Touch ID
    /// for passkey `UV`, or confirmation on an unassociated app).
    InteractionRequired,
    /// The user or closing sheet cancelled an interactive prompt.
    Cancelled,
    /// The person denied an `ask` (or it is in its 60-second deny cooldown).
    Denied,
    /// Another `ask` confirmation prompt is already open.
    Busy,
    /// The `ask` being answered is no longer pending: settled elsewhere,
    /// withdrawn by its origin, or expired.
    Withdrawn,
    /// A browser host asked for vault data for a browser profile the person
    /// hasn't enrolled (`browser-enroll`), or for none.
    NotEnrolled,
    /// Anything else, and any code this build doesn't know (a newer
    /// daemon's): take it as the daemon's word that the request failed,
    /// never as success.
    #[serde(other)]
    Failed,
}

impl ErrorCode {
    /// The code's wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::NotInitialized => "not-initialized",
            Self::NotFound => "not-found",
            Self::DomainMismatch => "domain-mismatch",
            Self::Exists => "exists",
            Self::Version => "version",
            Self::Weak => "weak",
            Self::WrongPassphrase => "wrong-passphrase",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate-limited",
            Self::InteractionRequired => "interaction-required",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Busy => "busy",
            Self::Withdrawn => "withdrawn",
            Self::NotEnrolled => "not-enrolled",
            Self::Failed => "failed",
        }
    }
}

/// Transport selection for `Command::QrPair`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum QrPairMode {
    Auto,
    Lan,
    Local { addr: String },
}

/// Payload of [`Event::QrReady`]. `uri` uses [`Secret`] so `Debug` redacts it.
#[derive(Debug, Serialize, Deserialize)]
pub struct QrReadyEvent {
    pub uri: Secret,
    pub fingerprint: String,
    pub transport_label: String,
    pub listen_hint: String,
    pub vaults: Vec<String>,
    pub total_member_vaults: usize,
    pub expires_unix: u64,
}

/// Payload of [`Event::QrConfirm`].
#[derive(Debug, Serialize, Deserialize)]
pub struct QrConfirmEvent {
    pub device_id: String,
    pub device_name: String,
    pub fingerprint: String,
    pub vaults: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// The code to type on a device that holds the vault.
    Code { code: String },
    /// Paired into `vault` by `inviter`. With `passphrase`, the device isn't
    /// set up and the answer must carry its new passphrase.
    Joined {
        vault: String,
        inviter: DeviceInfo,
        passphrase: bool,
    },
    /// `qr-pair`: the `dbjoin1:` QR URI is published and waiting for a scan.
    QrReady(Box<QrReadyEvent>),
    /// `qr-pair`: an iPhone submitted a verified join request; blocks awaiting
    /// human `Answer` (`true` = Approve, `false` = Cancel).
    QrConfirm(Box<QrConfirmEvent>),
    /// `qr-pair`: confirmed vaults were admitted, welcomed, and cleaned up.
    QrDone {
        device_name: String,
        vaults: Vec<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Answer {
    pub answer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

impl Answer {
    pub fn yes() -> Self {
        Self {
            answer: true,
            passphrase: None,
        }
    }

    pub fn no() -> Self {
        Self {
            answer: false,
            passphrase: None,
        }
    }

    pub fn passphrase(passphrase: Secret) -> Self {
        Self {
            answer: true,
            passphrase: Some(passphrase),
        }
    }
}

/// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
/// A vault an unlock moved from a v1 store, and its new recovery kit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigratedVault {
    pub vault: VaultInfo,
    /// Live items moved; the trash moved too.
    pub items: usize,
    pub recovery_kit: Secret,
}

/// A browser profile enrolled on this device (`browser-profiles`): never
/// its secret, only the hash's hex id the daemon keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfileInfo {
    /// The hex of the hash of its install secret.
    pub id: String,
    /// The browser and the browser and the profile's short id, as the daemon named it, as approved.
    pub label: String,
    /// When it was approved, Unix seconds.
    pub enrolled_unix: u64,
}

/// A vault an import created (`by_vault`), and its recovery kit, shown once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedVault {
    pub vault: VaultInfo,
    pub recovery_kit: Secret,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "kebab-case")]
pub enum Reply {
    Status(Box<Status>),
    Done,
    /// `app-activate` reached a running app.
    Activated,
    /// `app-activate` found no app: the caller starts one.
    NoApp,
    Vault {
        vault: VaultInfo,
    },
    /// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
    /// `unlock` that moved a v1 store to v2 first: every vault it moved,
    /// each with its new 24-word recovery kit, which the daemon keeps no
    /// copy of. Any other unlock answers `done`.
    Unlocked {
        migrated: Vec<MigratedVault>,
    },
    /// `vault-create`: the new vault and its 24-word recovery kit, which
    /// the daemon keeps no copy of.
    VaultCreated {
        vault: VaultInfo,
        recovery_kit: Secret,
    },
    Vaults {
        vaults: Vec<VaultInfo>,
    },
    /// `vault-status`.
    VaultStates {
        vaults: Vec<VaultState>,
    },
    /// `recovery-rotate`: the vault and its new 24-word kit, which the
    /// daemon keeps no copy of.
    RecoveryRotated {
        vault: VaultInfo,
        recovery_kit: Secret,
    },
    /// A vault's remote, redacted; `None` once removed or never set.
    Remote {
        remote: Option<RemoteInfo>,
    },
    RemoteSynced {
        report: RemoteReport,
    },
    /// A device added to (`pair`) or removed from (`device-remove`) a vault.
    Device {
        vault: VaultInfo,
        device: DeviceInfo,
    },
    /// One or more vaults paired with a mobile device via `qr-pair`.
    QrPaired {
        device: DeviceInfo,
        vaults: Vec<VaultInfo>,
    },
    Devices {
        devices: Vec<DeviceInfo>,
    },
    Sync {
        peers: Vec<PeerSync>,
    },
    Item {
        item: ItemInfo,
    },
    Items {
        items: Vec<ItemInfo>,
    },
    Tags {
        tags: Vec<TagCount>,
    },
    Import {
        report: ImportReport,
        /// The vaults it created, each with its recovery kit.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        created: Vec<CreatedVault>,
    },
    Code {
        code: Code,
    },
    Password {
        password: Secret,
    },
    SiteLogins {
        /// The page's site: its registrable domain.
        site: String,
        logins: Vec<SiteLogin>,
    },
    SiteFill {
        values: SiteValues,
    },
    SiteGenerated {
        password: Secret,
        /// Names it in `site-check` and `site-save`.
        id: String,
    },
    SiteCheck {
        status: SiteStatus,
        /// The logins with that username: those with another password for
        /// `update`, those with the same one for `same`.
        matches: Vec<LoginRef>,
    },
    SiteSaved {
        login: LoginRef,
        created: bool,
    },
    FormItems {
        identities: Vec<FormIdentity>,
        cards: Vec<FormCard>,
        /// Whether a card fill now would verify the user (Touch ID is on).
        can_verify: bool,
    },
    FormFill {
        kind: FormKind,
        /// The item's label.
        title: String,
        /// The fields asked for that it has, by name.
        values: BTreeMap<String, Secret>,
        /// Whether Touch ID verified the user for this fill.
        verified: bool,
    },
    Passkeys {
        rp_id: String,
        passkeys: Vec<SitePasskey>,
        /// Whether a ceremony now would verify the user (Touch ID is on).
        can_verify: bool,
        /// Whether it would with the vault passphrase instead, because this
        /// Mac has no Touch ID to offer: a site that requires verification
        /// can still get it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        can_verify_passphrase: bool,
    },
    /// A new passkey's registration. Binary values are base64url.
    PasskeyCreated {
        passkey: LoginRef,
        credential_id: String,
        client_data_json: String,
        attestation_object: String,
        authenticator_data: String,
        /// SubjectPublicKeyInfo DER.
        public_key: String,
        verified: bool,
    },
    /// A passkey sign-in. Binary values are base64url.
    PasskeyAssertion {
        credential_id: String,
        client_data_json: String,
        authenticator_data: String,
        signature: String,
        user_handle: String,
        verified: bool,
    },
    SendCreated {
        send: SendInfo,
        /// How receivers reach the daemon's send endpoint.
        sender: SenderInfo,
    },
    Sends {
        sends: Vec<SendInfo>,
    },
    Send {
        send: SendInfo,
    },
    Activity {
        entries: Vec<ActivityEntry>,
    },
    /// What `resolve` found, in reference order.
    Secrets {
        secrets: Vec<ResolvedSecret>,
    },
    Health {
        report: HealthReport,
    },
    AutofillStatus {
        initialized: bool,
        unlocked: bool,
        touch_id_ready: bool,
        touch_id_reset: bool,
        can_verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identities_hash: Option<String>,
    },
    AutofillIdentities {
        identities_hash: String,
        passwords: Vec<PasswordIdentity>,
        passkeys: Vec<PasskeyIdentity>,
        one_time_codes: Vec<OneTimeCodeIdentity>,
    },
    AutofillList {
        logins: Vec<SiteLogin>,
        passkeys: Vec<SitePasskey>,
        unassociated: bool,
        can_verify: bool,
        identities_hash: String,
    },
    AutofillFill {
        values: SiteValues,
        identities_hash: String,
    },
    AutofillPasskeyCreated {
        passkey: LoginRef,
        credential_id: String,
        client_data_hash: String,
        attestation_object: String,
        authenticator_data: String,
        public_key: String,
        verified: bool,
        identities_hash: String,
    },
    AutofillPasskeyAssertion {
        credential_id: String,
        client_data_hash: String,
        authenticator_data: String,
        signature: String,
        user_handle: String,
        verified: bool,
        identities_hash: String,
    },
    SshGenerated {
        private_key: Secret,
        public_key: String,
        fingerprint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// `run-taint` registered the caller: `run` (hex) ends it.
    RunTainted {
        run: Secret,
    },
    /// Approved secrets for `deadbolt ask`'s local broker.
    Asked {
        secrets: Vec<ResolvedSecret>,
        #[serde(default)]
        auto_approved: bool,
    },
    /// `browser-enroll` and `browser-profile`: whether the request's
    /// browser profile is enrolled now.
    BrowserProfile {
        enrolled: bool,
    },
    /// `browser-profiles`.
    BrowserProfiles {
        profiles: Vec<BrowserProfileInfo>,
    },
    /// `browser-fill` and `browser-fill-status`.
    BrowserFill {
        status: crate::daemon::FillStatus,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A code this build doesn't know reads as `failed`, never as something
    /// it might act on as success, and every known code still round-trips.
    #[test]
    fn an_unknown_error_code_is_failed() {
        let message: Message = serde_json::from_str(
            r#"{"type":"error","code":"a-code-from-the-future","message":"x"}"#,
        )
        .unwrap();
        let Message::Error { code, .. } = message else {
            panic!("{message:?}");
        };
        assert_eq!(code, ErrorCode::Failed);
        for code in [ErrorCode::Cancelled, ErrorCode::Locked, ErrorCode::Failed] {
            let json = serde_json::to_string(&code).unwrap();
            let back: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code, "{json}");
        }
    }
}
