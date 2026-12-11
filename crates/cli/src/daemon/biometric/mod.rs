//! Hardware-backed quick unlock enrollment and unlock for the local store.
//!
//! - **macOS:** `deadbolt-enclave` (Swift helper, SHA-256 pinned at build time)
//!   seals a random 256-bit `biometric_key` to a Secure Enclave P-256 key
//!   (`DBSE` v1 tokens).
//! - **Windows:**
//!   - **Mode A (Windows Hello):** isolated `deadbolt-hello.exe` (zero-crate
//!     WinRT helper, SHA-256 pinned + `FILE_SHARE_READ` handle-pinned +
//!     kill-on-close Job Object) using deterministic classic RSA-2048
//!     `KeyCredentialManager` with offline hardware NGC proof (`NgcKeyImplType`)
//!     and offline RSASSA-PKCS1-v1_5/SHA-256 verification (`DBWH` v1 tokens).
//!   - **Mode B ("With this PC"):** VBS per-boot `ECDH_P256` (`0x60000`, Tier
//!     B1, with `state/vbs-keys.ledger` cleanup) or TPM 2.0 ephemeral
//!     `OpaqueKeyBlob` + verified BitLocker ON on both vault & OS volumes
//!     (Tier B2), bound to a per-boot/per-logon `session_anchor` and physical
//!     unlocked console session (`DBWH` v1 tokens).

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
#[cfg(windows)]
use sha2::{Digest, Sha256};

use crate::disk::Zeroizing;
use crate::lock;

mod enroll;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(windows)]
pub(crate) mod windows;

/// Default passphrase confirmation cadence for Touch ID / Windows Hello (14 days).
#[cfg(test)]
pub const MAX_AGE_SECS: u64 = crate::protocol::DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS;

/// Maximum time an interactive biometric prompt may stay open before the helper
/// is killed and the dialog dismissed.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

/// Timeout for non-interactive helper probes (`status`, `seal`, `open-pubkey`).
#[cfg(any(target_os = "macos", windows))]
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

const AVAILABLE_TTL: Duration = Duration::from_secs(60);
const UNAVAILABLE_TTL: Duration = Duration::from_secs(2);

#[cfg(not(windows))]
pub(crate) const MAGIC: &[u8; 4] = b"DBSE";
#[cfg(windows)]
pub(crate) const MAGIC: &[u8; 4] = b"DBWH";

pub(super) const VERSION: u8 = 1;
pub(super) const FLAG_BIOMETRY_CURRENT_SET: u8 = 1 << 0;
pub(super) const FLAG_DEVICE_SESSION: u8 = 1 << 1;
pub(super) const HEADER_LEN: usize = 4 + 1 + 1 + 8;

/// Which hardware policy seals a quick-unlock slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotMode {
    /// Touch ID (`.biometryCurrentSet`) on macOS, or Windows Hello on Windows.
    Biometry,
    /// `With this Mac` (Secure Enclave + `kern.bootsessionuuid`) on macOS, or
    /// `With this PC` (VBS per-boot / TPM 2.0 + BitLocker + `session_anchor`)
    /// on Windows.
    DeviceSession,
}

impl SlotMode {
    pub fn of(method: crate::protocol::UnlockMethod) -> Option<Self> {
        match method {
            crate::protocol::UnlockMethod::Passphrase => None,
            crate::protocol::UnlockMethod::TouchId => Some(Self::Biometry),
            crate::protocol::UnlockMethod::DeviceSession => Some(Self::DeviceSession),
        }
    }

    #[cfg(target_os = "macos")]
    fn cli_name(self) -> &'static str {
        match self {
            Self::Biometry => "biometry",
            Self::DeviceSession => "session",
        }
    }
}

/// Test-only policy switches for exercising the macOS Secure Enclave headlessly.
#[cfg(all(test, target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealPolicy {
    /// Require `.biometryCurrentSet` in the Secure Enclave key's access control.
    pub require_biometry: bool,
    /// Allow macOS to display the interactive Touch ID prompt during `unseal`.
    pub interactive: bool,
    /// Optional test sleep before unsealing (`--sleep-ms`).
    pub sleep_ms: u32,
}

#[cfg(all(test, target_os = "macos"))]
impl SealPolicy {
    pub const TOUCH_ID: Self = Self {
        require_biometry: true,
        interactive: true,
        sleep_ms: 0,
    };

    pub const HEADLESS_TEST: Self = Self {
        require_biometry: false,
        interactive: false,
        sleep_ms: 0,
    };
}

/// Capabilities reported by the platform quick-unlock probe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BiometricStatus {
    /// Hardware session-unlock capability (`Secure Enclave` on macOS; VBS
    /// per-boot or TPM 2.0 + BitLocker ON on Windows).
    pub enclave: bool,
    /// Biometric capability (`Touch ID` on macOS; hardware TPM 2.0 + Windows
    /// Hello supported on Windows).
    pub biometrics: bool,
    pub console_unlocked: bool,
    /// Boot session UUID on macOS, or `session_anchor` on Windows.
    pub boot_uuid: Option<[u8; 16]>,
}

impl BiometricStatus {
    /// Whether Touch ID (macOS) or Windows Hello (Windows) is available.
    pub fn is_available(self) -> bool {
        #[cfg(windows)]
        {
            self.biometrics
        }
        #[cfg(not(windows))]
        {
            self.enclave && self.biometrics
        }
    }

    /// Whether `With this Mac` / `With this PC` session unlock is available.
    pub fn is_session_available(self) -> bool {
        self.enclave && self.boot_uuid.is_some()
    }
}

/// Metadata parsed from a `"biometric.token"` header (`"DBSE"` / `"DBWH"`),
/// kept in daemon memory so `status()` never opens the sealed store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenMeta {
    pub flags: u8,
    pub created_at: u64,
    /// Boot session UUID (macOS) or `session_anchor` (Windows) embedded in a
    /// `DeviceSession` slot, if any.
    pub boot_uuid: Option<[u8; 16]>,
}

impl TokenMeta {
    /// Whether this token matches `mode`, is within `max_age_secs` (when set),
    /// and (for `DeviceSession`) matches `current_boot_uuid`.
    pub fn is_ready_for(
        self,
        mode: SlotMode,
        max_age_secs: Option<u64>,
        current_boot_uuid: Option<[u8; 16]>,
        now_secs: u64,
    ) -> bool {
        let flag_ok = match mode {
            SlotMode::Biometry => {
                (self.flags & FLAG_BIOMETRY_CURRENT_SET != 0)
                    && (self.flags & FLAG_DEVICE_SESSION == 0)
            }
            SlotMode::DeviceSession => {
                (self.flags & FLAG_DEVICE_SESSION != 0)
                    && (self.flags & FLAG_BIOMETRY_CURRENT_SET == 0)
            }
        };
        if !flag_ok || now_secs < self.created_at {
            return false;
        }
        if let Some(max) = max_age_secs
            && now_secs - self.created_at > max
        {
            return false;
        }
        if mode == SlotMode::DeviceSession
            && let Some(cur) = current_boot_uuid
            && self.boot_uuid != Some(cur)
        {
            return false;
        }
        true
    }

    /// Whether this token was enrolled for biometry and is within the default
    /// 14-day fresh-passphrase window.
    #[cfg(test)]
    pub fn is_ready(self, now_secs: u64) -> bool {
        self.is_ready_for(SlotMode::Biometry, Some(MAX_AGE_SECS), None, now_secs)
    }
}

/// Sealed biometric key + token ready to be written into the sealed store.
pub struct SealedBiometric {
    pub key: Zeroizing<[u8; 32]>,
    pub token: Vec<u8>,
    pub meta: TokenMeta,
    /// Windows Hello credential anchor (`cred_name` + `pubkey_spki`) to persist
    /// inside `device_root`-sealed local state metadata so UV verification
    /// never trusts `biometric.slot` on disk alone.
    #[cfg(windows)]
    pub win_hello_anchor: Option<windows::WinHelloAnchor>,
}

/// Handle used by the daemon to cancel an in-flight biometric helper prompt
/// (on passphrase `Unlock`, `Lock`, `TouchIdSet`, `Stop`, or `Daemon` drop),
/// immediately killing the helper process and dismissing the OS dialog.
#[derive(Default)]
pub struct CancelHandle {
    pub(super) cancelled: Mutex<bool>,
    pub(super) cv: Condvar,
}

impl CancelHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        let mut guard = lock(&self.cancelled);
        *guard = true;
        self.cv.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        *lock(&self.cancelled)
    }
}

/// Why a biometric enrollment or unlock attempt did not succeed.
#[derive(Debug)]
pub enum UnlockError {
    NotEnrolled,
    Cancelled,
    /// Nobody answered the biometric prompt before [`PROMPT_TIMEOUT`]: a
    /// cancel as far as the caller is concerned, but its own kind.
    TimedOut,
    Unavailable(String),
    Expired(String),
    Invalidated(String),
    Store(crate::disk::Error),
    Other(anyhow::Error),
}

impl UnlockError {
    /// The failure's fixed kind, for a span attribute or a log field: never
    /// the message, which can name a key or what the store said.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotEnrolled => "not-enrolled",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed-out",
            Self::Unavailable(_) => "unavailable",
            Self::Expired(_) => "expired",
            Self::Invalidated(_) => "invalidated",
            Self::Store(_) => "store",
            Self::Other(_) => "other",
        }
    }
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = if cfg!(windows) {
            "Windows Hello"
        } else {
            "Touch ID"
        };
        match self {
            Self::NotEnrolled => write!(f, "{label} unlock is not enrolled for this store"),
            Self::Cancelled => write!(f, "{label} prompt was cancelled"),
            Self::TimedOut => write!(f, "{label} prompt timed out"),
            Self::Unavailable(msg) => write!(f, "{label} is not available right now: {msg}"),
            Self::Expired(msg) => write!(
                f,
                "{label} was reset ({msg}); enter your passphrase to unlock"
            ),
            Self::Invalidated(msg) => write!(
                f,
                "{label} was reset ({msg}); enter your passphrase to unlock"
            ),
            Self::Store(err) => err.fmt(f),
            Self::Other(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for UnlockError {}

impl From<crate::disk::Error> for UnlockError {
    fn from(err: crate::disk::Error) -> Self {
        Self::Store(err)
    }
}

impl From<anyhow::Error> for UnlockError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

#[derive(Debug)]
pub struct ParsedToken<'a> {
    pub meta: TokenMeta,
    pub header_aad: &'a [u8],
    pub enclave_blob: &'a [u8],
}

#[cfg(any(target_os = "macos", windows, test))]
pub(super) fn encode_header_with_flags(flags: u8, created_at: u64) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = flags;
    header[6..14].copy_from_slice(&created_at.to_le_bytes());
    header
}

#[cfg(test)]
fn encode_header(require_biometry: bool, created_at: u64) -> [u8; HEADER_LEN] {
    encode_header_with_flags(
        if require_biometry {
            FLAG_BIOMETRY_CURRENT_SET
        } else {
            0
        },
        created_at,
    )
}

pub fn parse_token(token: &[u8]) -> Result<ParsedToken<'_>> {
    if token.len() <= HEADER_LEN + 3 {
        bail!("biometric token is truncated");
    }
    if &token[..4] != MAGIC {
        bail!("biometric token has wrong magic");
    }
    let version = token[4];
    if version != VERSION {
        bail!("unsupported biometric token version {version}");
    }
    let flags = token[5];
    let created_at = u64::from_le_bytes([
        token[6], token[7], token[8], token[9], token[10], token[11], token[12], token[13],
    ]);
    let enclave_blob = &token[HEADER_LEN..];
    let boot_uuid = if flags & FLAG_DEVICE_SESSION != 0 {
        if enclave_blob.len() < 17 || enclave_blob[0] != 16 {
            bail!("session unlock token is missing its boot session anchor");
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&enclave_blob[1..17]);
        Some(uuid)
    } else {
        None
    };
    Ok(ParsedToken {
        meta: TokenMeta {
            flags,
            created_at,
            boot_uuid,
        },
        header_aad: &token[..HEADER_LEN],
        enclave_blob,
    })
}

/// Parses [`TokenMeta`] from raw `"biometric.token"` bytes.
pub fn token_meta(token: Option<&[u8]>) -> Option<TokenMeta> {
    parse_token(token?).ok().map(|p| p.meta)
}

/// Reads [`TokenMeta`] once from `data_dir` at daemon startup.
pub fn read_token_meta(data_dir: &Path) -> Option<TokenMeta> {
    if !crate::disk::is_initialized(data_dir) {
        return None;
    }
    let token = crate::disk::biometric_token(data_dir).ok().flatten()?;
    token_meta(Some(&token))
}

/// Whether quick unlock was reset (a wiped or expired slot) and not enrolled
/// again since, from the marker beside `config.toml` ([`note_reset`]).
pub fn was_reset(marker: &Path) -> bool {
    marker.exists()
}

/// Records, or clears, that quick unlock was reset. Best effort: failing to
/// write a state file must not fail an unlock or a lock.
pub fn note_reset(marker: &Path, reset: bool) {
    let result = if reset {
        #[cfg(windows)]
        {
            use std::io::Write;
            let parent = marker
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            deadbolt_os::fs::create_private_dir_all(parent).and_then(|()| {
                let (mut file, tmp) =
                    deadbolt_os::fs::create_private_temp_file(parent, ".touch-id-reset-")?;
                let written = (|| -> std::io::Result<()> {
                    file.write_all(b"reset\n")?;
                    deadbolt_os::fs::sync_file(&file)?;
                    drop(file);
                    deadbolt_os::fs::replace_file_atomic(&tmp, marker)
                })();
                if written.is_err() {
                    let _removed = deadbolt_os::fs::delete_posix(&tmp);
                }
                written
            })
        }
        #[cfg(not(windows))]
        {
            let made = match marker.parent() {
                Some(parent) => std::fs::create_dir_all(parent),
                None => Ok(()),
            };
            made.and_then(|()| {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true).truncate(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(marker)
                    .and_then(|mut file| file.write_all(b"reset\n"))
            })
        }
    } else {
        match std::fs::remove_file(marker) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    };
    if let Err(error) = result {
        tracing::warn!("recording the quick unlock reset state: {error}");
    }
}

/// Returns true only when `err` indicates that the biometric header entries
/// (`"biometric.token"` / `"keyset.biometric"`) are invalid or incomplete, not
/// when `open_db` or `Header::read` reports general database corruption.
pub fn is_biometric_slot_error(err: &crate::disk::Error) -> bool {
    match err {
        crate::disk::Error::InvalidBiometric => true,
        crate::disk::Error::Corrupt(msg) => msg.starts_with("biometric slot is malformed"),
        _ => false,
    }
}

/// Clears the biometric slot in `data_dir` only if `"biometric.token"` still
/// matches `expected_token` (or if the biometric header entry itself is
/// incomplete). Returns whether the slot was cleared.
pub fn clear_biometric_if_matches(data_dir: &Path, expected_token: &[u8]) -> bool {
    match crate::disk::biometric_token(data_dir) {
        Ok(Some(current)) if current == expected_token => {
            crate::disk::clear_biometric(data_dir).unwrap_or(false)
        }
        Err(ref err) if is_biometric_slot_error(err) => {
            crate::disk::clear_biometric(data_dir).unwrap_or(false)
        }
        _ => false,
    }
}

/// RFC 2104 HMAC-SHA256 over `data` using `key`, returning a zeroizing 32-byte tag.
#[cfg(windows)]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK: usize = 64;
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(data);
    let inner_hash = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash.as_slice());
    Zeroizing::new(outer.finalize().into())
}

/// RFC 5869 HKDF-SHA256 (Extract + single-block Expand to 32 bytes).
#[cfg(windows)]
pub(crate) fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let salt_bytes = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    let prk = hmac_sha256(salt_bytes, ikm);
    let mut expand_input = Zeroizing::new(Vec::with_capacity(info.len() + 1));
    expand_input.extend_from_slice(info);
    expand_input.push(1u8);
    hmac_sha256(prk.as_slice(), &expand_input)
}

static CACHED_STATUS: Mutex<Option<(BiometricStatus, Instant)>> = Mutex::new(None);
static STATUS_REFRESHING: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "macos", windows))]
pub(super) static WARNED_HELPER: AtomicBool = AtomicBool::new(false);

/// Returns the cached availability without blocking the caller.
pub fn cached_status() -> BiometricStatus {
    let now = Instant::now();
    let cached = *lock(&CACHED_STATUS);
    if let Some((status, at)) = cached {
        let ttl = if status.is_available() || status.is_session_available() {
            AVAILABLE_TTL
        } else {
            UNAVAILABLE_TTL
        };
        if now.saturating_duration_since(at) < ttl {
            return status;
        }
    }
    spawn_background_refresh();
    cached.map(|(status, _)| status).unwrap_or_default()
}

/// Triggers a non-blocking background refresh of [`CACHED_STATUS`] on the
/// current Tokio runtime if no refresh is already running.
pub fn spawn_background_refresh() {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if STATUS_REFRESHING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    drop(handle.spawn_blocking(|| {
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                STATUS_REFRESHING.store(false, Ordering::Release);
            }
        }
        let _guard = ResetGuard;
        refresh_status()
    }));
}

/// Re-probes platform quick-unlock capabilities immediately (blocking) for
/// `data_dir` and updates the cache.
pub fn refresh_status_for(data_dir: &Path) -> BiometricStatus {
    #[cfg(target_os = "macos")]
    let status = {
        let _ = data_dir;
        match macos::status() {
            Ok(status) => {
                WARNED_HELPER.store(false, Ordering::Relaxed);
                status
            }
            Err(err) => {
                if !WARNED_HELPER.swap(true, Ordering::Relaxed) {
                    tracing::warn!("Touch ID status probe failed: {err:#}");
                }
                BiometricStatus::default()
            }
        }
    };
    #[cfg(windows)]
    let status = match windows::status(data_dir) {
        Ok(status) => {
            WARNED_HELPER.store(false, Ordering::Relaxed);
            status
        }
        Err(err) => {
            if !WARNED_HELPER.swap(true, Ordering::Relaxed) {
                tracing::warn!("Windows Hello status probe failed: {err:#}");
            }
            BiometricStatus::default()
        }
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let status = {
        let _ = data_dir;
        BiometricStatus::default()
    };

    *lock(&CACHED_STATUS) = Some((status, Instant::now()));
    status
}

/// Re-probes platform quick-unlock capabilities immediately (blocking) using
/// default paths and updates the cache.
pub fn refresh_status() -> BiometricStatus {
    let data_dir = crate::paths::Paths::get().data;
    refresh_status_for(&data_dir)
}

/// Resolves the shared macOS App Group container directory.
#[cfg(unix)]
pub fn group_container(group: &str) -> anyhow::Result<Option<std::path::PathBuf>> {
    #[cfg(target_os = "macos")]
    {
        macos::group_container(group)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = group;
        Ok(None)
    }
}

/// Returns the verified `deadbolt-enclave` helper path on macOS.
#[cfg(target_os = "macos")]
pub(super) fn verified_helper_path() -> anyhow::Result<std::path::PathBuf> {
    macos::verified_helper_path()
}

/// Generates a fresh hardware-bound key for `mode` and seals a new 256-bit
/// `biometric_key` without touching the sealed store.
#[cfg(not(windows))]
pub fn seal_new_for(mode: SlotMode, now_secs: u64) -> Result<SealedBiometric, UnlockError> {
    seal_inner(mode, mode == SlotMode::Biometry, now_secs)
}

/// Enrolls a fresh hardware-bound key for `mode` and writes the slot into `store`.
#[cfg(not(windows))]
pub fn enroll_for(
    store: &crate::disk::Unlocked,
    mode: SlotMode,
    now_secs: u64,
) -> Result<TokenMeta, UnlockError> {
    let sealed = seal_new_for(mode, now_secs)?;
    store.set_biometric(&sealed.key, &sealed.token)?;
    Ok(sealed.meta)
}

#[cfg(all(test, target_os = "macos"))]
pub fn enroll_with_policy(
    store: &crate::disk::Unlocked,
    policy: SealPolicy,
    now_secs: u64,
) -> Result<TokenMeta, UnlockError> {
    let sealed = seal_inner(SlotMode::Biometry, policy.require_biometry, now_secs)?;
    store.set_biometric(&sealed.key, &sealed.token)?;
    Ok(sealed.meta)
}

#[cfg(not(windows))]
fn seal_inner(
    mode: SlotMode,
    require_biometry: bool,
    now_secs: u64,
) -> Result<SealedBiometric, UnlockError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (mode, require_biometry, now_secs);
        Err(UnlockError::Unavailable(
            "Quick unlock is only supported on macOS and Windows".into(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let key = crate::disk::generate_biometric_key()?;
        let flags = match mode {
            SlotMode::Biometry if require_biometry => FLAG_BIOMETRY_CURRENT_SET,
            SlotMode::Biometry => 0,
            SlotMode::DeviceSession => FLAG_DEVICE_SESSION,
        };
        let header = encode_header_with_flags(flags, now_secs);
        let enclave_blob = macos::seal(&key, &header, mode, require_biometry)?;
        let mut token = Vec::with_capacity(header.len() + enclave_blob.len());
        token.extend_from_slice(&header);
        token.extend_from_slice(&enclave_blob);
        let parsed = parse_token(&token).map_err(UnlockError::Other)?;
        Ok(SealedBiometric {
            key,
            meta: parsed.meta,
            token,
        })
    }
}

/// Validates the header, mode, boot anchor, and age of `token` before invoking
/// the platform helper.
pub fn validate_token_for(
    token: &[u8],
    mode: SlotMode,
    require_biometry: bool,
    max_age_secs: Option<u64>,
    current_boot_uuid: Option<[u8; 16]>,
    now_secs: u64,
) -> Result<ParsedToken<'_>, UnlockError> {
    let parsed = parse_token(token).map_err(|e| UnlockError::Invalidated(e.to_string()))?;
    if now_secs < parsed.meta.created_at {
        return Err(UnlockError::Expired(
            "system clock is earlier than quick unlock enrollment time".into(),
        ));
    }
    if let Some(max) = max_age_secs
        && now_secs - parsed.meta.created_at > max
    {
        return Err(UnlockError::Expired(
            "passphrase confirmation interval elapsed".into(),
        ));
    }
    let session_label = if cfg!(windows) {
        "With this PC"
    } else {
        "With this Mac"
    };
    let bio_label = if cfg!(windows) {
        "Windows Hello"
    } else {
        "Touch ID"
    };
    match mode {
        SlotMode::Biometry => {
            if parsed.meta.flags & FLAG_DEVICE_SESSION != 0 {
                return Err(UnlockError::Invalidated(format!(
                    "token was enrolled for {session_label}, not {bio_label}"
                )));
            }
            if require_biometry && (parsed.meta.flags & FLAG_BIOMETRY_CURRENT_SET == 0) {
                return Err(UnlockError::Invalidated(
                    "token was not enrolled with biometryCurrentSet".into(),
                ));
            }
        }
        SlotMode::DeviceSession => {
            if parsed.meta.flags & FLAG_DEVICE_SESSION == 0
                || parsed.meta.flags & FLAG_BIOMETRY_CURRENT_SET != 0
            {
                return Err(UnlockError::Invalidated(format!(
                    "token was not enrolled for {session_label}"
                )));
            }
            if let Some(cur) = current_boot_uuid
                && parsed.meta.boot_uuid != Some(cur)
            {
                return Err(UnlockError::Invalidated(if cfg!(windows) {
                    "PC restarted or logon session changed since quick unlock was enrolled".into()
                } else {
                    "Mac restarted since session unlock was enrolled".into()
                }));
            }
        }
    }
    Ok(parsed)
}

/// Validates a biometric token against the default 14-day window (used by tests).
#[cfg(test)]
pub fn validate_token(
    token: &[u8],
    require_biometry: bool,
    now_secs: u64,
) -> Result<ParsedToken<'_>, UnlockError> {
    validate_token_for(
        token,
        SlotMode::Biometry,
        require_biometry,
        Some(MAX_AGE_SECS),
        None,
        now_secs,
    )
}

/// Unseals the 32-byte `biometric_key` from `token` without holding the sealed
/// store open while the prompt is on screen.
#[expect(
    clippy::too_many_arguments,
    reason = "unlock policy, cadence, boot session, reason, cancellation and timeout"
)]
pub fn unseal_token_for(
    token: &[u8],
    mode: SlotMode,
    max_age_secs: Option<u64>,
    current_boot_uuid: Option<[u8; 16]>,
    now_secs: u64,
    reason: &str,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    unseal_token_with_context(
        token,
        mode,
        max_age_secs,
        current_boot_uuid,
        now_secs,
        reason,
        cancel,
        timeout,
        None,
        None,
    )
}

/// Unseals the 32-byte `biometric_key` from `token`, additionally accepting
/// `data_dir` (for Windows BitLocker volume verification) and `caller_pid`
/// (for Windows physical console session binding).
#[expect(
    clippy::too_many_arguments,
    reason = "unlock policy, cadence, boot session, reason, cancellation, timeout, vault dir and caller pid"
)]
pub fn unseal_token_with_context(
    token: &[u8],
    mode: SlotMode,
    max_age_secs: Option<u64>,
    current_boot_uuid: Option<[u8; 16]>,
    now_secs: u64,
    reason: &str,
    cancel: &CancelHandle,
    timeout: Duration,
    data_dir: Option<&Path>,
    caller_pid: Option<u32>,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    #[cfg(not(windows))]
    let _ = (data_dir, caller_pid);

    unseal_token_inner(
        token,
        mode,
        mode == SlotMode::Biometry,
        mode == SlotMode::Biometry,
        max_age_secs,
        current_boot_uuid,
        0,
        now_secs,
        reason,
        cancel,
        timeout,
        #[cfg(windows)]
        data_dir,
        #[cfg(windows)]
        caller_pid,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper shared between production quick-unlock unseal and tests"
)]
fn unseal_token_inner(
    token: &[u8],
    mode: SlotMode,
    require_biometry: bool,
    interactive: bool,
    max_age_secs: Option<u64>,
    current_boot_uuid: Option<[u8; 16]>,
    sleep_ms: u32,
    now_secs: u64,
    reason: &str,
    cancel: &CancelHandle,
    timeout: Duration,
    #[cfg(windows)] data_dir: Option<&Path>,
    #[cfg(windows)] caller_pid: Option<u32>,
) -> Result<Zeroizing<[u8; 32]>, UnlockError> {
    if cancel.is_cancelled() {
        return Err(UnlockError::Cancelled);
    }
    let parsed = validate_token_for(
        token,
        mode,
        require_biometry,
        max_age_secs,
        current_boot_uuid,
        now_secs,
    )?;

    #[cfg(target_os = "macos")]
    {
        macos::unseal(
            parsed.header_aad,
            parsed.enclave_blob,
            mode,
            require_biometry,
            interactive,
            sleep_ms,
            reason,
            cancel,
            timeout,
        )
    }
    #[cfg(windows)]
    {
        let _ = (interactive, sleep_ms, reason);
        let default_dir;
        let vault_dir = match data_dir {
            Some(d) => d,
            None => {
                default_dir = crate::paths::Paths::get().data;
                &default_dir
            }
        };
        windows::unseal(
            parsed.header_aad,
            parsed.enclave_blob,
            mode,
            vault_dir,
            caller_pid,
            cancel,
            timeout,
        )
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (
            parsed.header_aad,
            parsed.enclave_blob,
            interactive,
            sleep_ms,
            reason,
            timeout,
        );
        if cancel.is_cancelled() {
            return Err(UnlockError::Cancelled);
        }
        Err(UnlockError::Unavailable(
            "Quick unlock is only supported on macOS and Windows".into(),
        ))
    }
}

#[cfg(all(test, target_os = "macos"))]
pub fn unlock_with_policy(
    data_dir: &Path,
    policy: SealPolicy,
    now_secs: u64,
    reason: &str,
    cancel: &CancelHandle,
    timeout: Duration,
) -> Result<crate::disk::Unlocked, UnlockError> {
    let token = match crate::disk::biometric_token(data_dir) {
        Ok(Some(token)) => token,
        Ok(None) => return Err(UnlockError::NotEnrolled),
        Err(ref err) if is_biometric_slot_error(err) => {
            drop(crate::disk::clear_biometric(data_dir));
            return Err(UnlockError::Invalidated(err.to_string()));
        }
        Err(err) => return Err(UnlockError::Store(err)),
    };

    let key = match unseal_token_inner(
        &token,
        SlotMode::Biometry,
        policy.require_biometry,
        policy.interactive,
        Some(MAX_AGE_SECS),
        None,
        policy.sleep_ms,
        now_secs,
        reason,
        cancel,
        timeout,
    ) {
        Ok(key) => key,
        Err(UnlockError::TimedOut) => {
            return Err(UnlockError::Unavailable("Touch ID prompt timed out".into()));
        }
        Err(err @ (UnlockError::Invalidated(_) | UnlockError::Expired(_))) => {
            if !cancel.is_cancelled() {
                clear_biometric_if_matches(data_dir, &token);
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    match crate::disk::unlock_biometric(data_dir, &key) {
        Ok(unlocked) => Ok(unlocked),
        Err(ref err) if is_biometric_slot_error(err) => {
            if !cancel.is_cancelled() {
                clear_biometric_if_matches(data_dir, &token);
            }
            Err(UnlockError::Invalidated(
                "biometric key rejected by store header".into(),
            ))
        }
        Err(err) => Err(UnlockError::Store(err)),
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "macos"))]
mod macos_tests;

#[cfg(all(test, windows))]
mod windows_tests;
