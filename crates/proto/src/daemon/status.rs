//! What a daemon says about itself: its `Status`, and the vaults, devices and
//! peers it reports.

use serde::{Deserialize, Serialize};

use super::CallerInfo;

/// How long a copied secret stays on the clipboard when nothing says
/// otherwise: `config.toml`'s `clipboard_clear_secs` default.
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Default idle auto-lock timeout when `unlock_timeout` is omitted (10 minutes).
pub const DEFAULT_UNLOCK_TIMEOUT_SECS: u64 = 10 * 60;

/// Default passphrase confirmation cadence for Touch ID unlock (14 days).
pub const DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS: u64 = 14 * 24 * 60 * 60;

/// Default passphrase confirmation cadence for `With this Mac` unlock (8 hours).
pub const DEFAULT_SESSION_PASSPHRASE_AFTER_SECS: u64 = 8 * 60 * 60;

/// Hard ceiling for `With this Mac` timed passphrase cadence (24 hours; `0` means until restart).
pub const MAX_SESSION_PASSPHRASE_AFTER_SECS: u64 = 24 * 60 * 60;

/// How this device unlocks after locking, stored locally in `config.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockMethod {
    /// Always ask for the master passphrase.
    #[default]
    Passphrase,
    /// Secure Enclave key gated by Touch ID (`.biometryCurrentSet`).
    TouchId,
    /// Secure Enclave key bound to this boot session while the Mac is unlocked.
    DeviceSession,
}

impl UnlockMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::TouchId => "touch-id",
            Self::DeviceSession => "device-session",
        }
    }
}

fn default_clipboard_clear_secs() -> u64 {
    DEFAULT_CLIPBOARD_CLEAR_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    pub version: String,
    pub protocol: u32,
    /// The daemon's executable, so a client that can't use it can say which one runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// The store directory this daemon serves.
    pub home: String,
    pub initialized: bool,
    pub unlocked: bool,
    /// Seconds until the idle timeout locks the store.
    pub locks_in_secs: Option<u64>,
    /// The idle timeout in force: `None` never locks. `Command::SettingsSet`
    /// changes it, and the daemon applies it to the open vault at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_timeout_secs: Option<u64>,
    /// Whether the vault locks when this computer sleeps or its screen locks.
    #[serde(default)]
    pub lock_on_sleep: bool,
    /// Whether opt-in Have I Been Pwned breach checks are on.
    #[serde(default)]
    pub breach_checks_enabled: bool,
    /// How long a copied secret stays on the clipboard, in seconds.
    #[serde(default = "default_clipboard_clear_secs")]
    pub clipboard_clear_secs: u64,
    /// Vault names or ids whose items `deadbolt ask` brokers without prompting
    /// while unlocked (configured via `auto_approve_vaults` in config.toml).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_approve_vaults: Vec<String>,
    pub device: Option<DeviceInfo>,
    pub vaults: Vec<VaultInfo>,
    pub peers_online: usize,
    pub peers: usize,
    /// Whether this device has Touch ID hardware and an enrolled finger.
    pub touch_id_available: bool,
    /// Whether this device has a hardware Secure Enclave (for `With this Mac`).
    #[serde(default)]
    pub enclave_available: bool,
    /// Configured quick-unlock method on this device.
    #[serde(default)]
    pub unlock_method: UnlockMethod,
    /// Passphrase confirmation cadence for quick unlock in seconds; `None`
    /// means never (for Touch ID) or until restart (for `With this Mac`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_after_secs: Option<u64>,
    /// Whether Touch ID unlock is turned on in config.toml.
    pub touch_id_enabled: bool,
    /// Whether the locked store can be unlocked with Touch ID right now.
    pub touch_id_ready: bool,
    /// Whether Touch ID is enabled on this store, but its enrolled slot was
    /// reset (expired, fingerprint set changed, or passphrase changed).
    pub touch_id_reset: bool,
    /// Whether the locked store can be unlocked with quick unlock (Touch ID or
    /// `With this Mac`) right now.
    #[serde(default)]
    pub quick_unlock_ready: bool,
    /// Whether quick unlock is enabled, but its enrolled slot was reset
    /// (expired, fingerprints changed, or Mac restarted).
    #[serde(default)]
    pub quick_unlock_reset: bool,
    /// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
    /// Whether the store is still a v1 `store.redb`, which the next unlock
    /// moves to v2 (`initialized` is true meanwhile).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub v1_store: bool,
    /// How the daemon sees the client asking (`deadbolt debug whoami`).
    pub caller: CallerInfo,
    /// A newer Deadbolt for this install, from the daemon's background
    /// check; `deadbolt update` installs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateInfo>,
    /// Where the daemon posts OTLP traces (loopback only), when telemetry
    /// is on. Additive: older builds don't send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_endpoint: Option<String>,
    /// Spans the daemon dropped: its queue was full, or the collector
    /// couldn't be reached.
    #[serde(default)]
    pub telemetry_dropped: u64,
}

/// A newer Deadbolt the daemon's background check found (docs/releasing.md,
/// "Updater").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub version: String,
    /// How this Deadbolt is installed: `app`, `curl`, `standalone`, `brew`,
    /// `npm`, `pnpm`, `bun`, `yarn` or `package` (a JavaScript package
    /// manager that didn't say it has it).
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    pub default: bool,
    pub members: usize,
    /// Whether this device is still a member.
    pub member: bool,
    /// Present when the history could not be loaded. Membership is unknown,
    /// `members` is zero, and the encrypted entries remain on disk.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: Option<String>,
    pub this: bool,
    pub connected: bool,
    /// Unix seconds of the last successful sync with this device.
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSync {
    pub device: DeviceInfo,
    pub sent: usize,
    pub received: usize,
    pub error: Option<String>,
}
