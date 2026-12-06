//! `MobileSession`: the foreground iOS app's unlocked session, wrapped inside
//! `Mutex<Option<SessionInner>>` so `lock()` deterministically wipes all keys
//! (`DeviceRoot`, `seed`, `Engine`, `EpochKeyring`, `CapTable`) at once.

pub(crate) mod drain;
mod items;
mod outbox;
mod vaults;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use deadbolt_core::VaultId;
use deadbolt_core::health::{PassphraseStrength, passphrase_strength};
use deadbolt_engine::Engine;
use deadbolt_engine::clock::Clock;
use deadbolt_proto::peer::clean_name;
use zeroize::Zeroizing;

use crate::approve::{self, ApprovalState};
use crate::pair;
use crate::remote::run_async;
use crate::store::{KdfParams, MobileStore, random_key};
use crate::types::*;

/// AutoFill `ViewerKeyBundle` TTL: 30 days, refreshed on every foreground repack.
pub const VIEWER_BUNDLE_TTL_SECS: u64 = 30 * 86_400;

struct WallClock;

impl Clock for WallClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "the mobile session's default clock; callers can pass explicit timestamps"
    )]
    fn now(&self) -> Duration {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "wall-clock fallback when now_unix == 0"
)]
fn resolve_now(now_unix: u64) -> u64 {
    if now_unix > 0 {
        now_unix
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

#[derive(Clone)]
struct SharedMobileStore(Arc<MobileStore>);

impl deadbolt_engine::VaultStore for SharedMobileStore {
    fn device_seed(&self) -> &[u8; 32] {
        self.0.device_seed()
    }
    fn for_each_frame(
        &self,
        each: &mut dyn FnMut(VaultId, &[u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.0.for_each_frame(each)
    }
    fn append(
        &self,
        vault: VaultId,
        frames: &mut dyn Iterator<Item = &deadbolt_core::v2::Frame>,
    ) -> anyhow::Result<()> {
        self.0.append(vault, frames)
    }
    fn meta_get(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        self.0.meta_get(name)
    }
    fn meta_set(&self, name: &str, value: &[u8]) -> anyhow::Result<()> {
        self.0.meta_set(name, value)
    }
    fn uncertain(&self, error: &anyhow::Error) -> Option<String> {
        self.0.uncertain(error)
    }
    fn packs(&self) -> Option<&dyn deadbolt_engine::PackStore> {
        Some(&*self.0)
    }
}

pub(super) struct SessionInner {
    pub(super) store: Arc<MobileStore>,
    pub(super) engine: Engine,
    pub(super) approvals: ApprovalState,
}

/// Unlocked Deadbolt v2 session for `Deadbolt.app`.
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct MobileSession {
    pub(crate) inner: Mutex<Option<SessionInner>>,
}

impl MobileSession {
    #[cfg(test)]
    pub(crate) fn set_approval_caps_for_test(&self, max_snapshots: usize, max_invalidated: usize) {
        if let Some(s) = self.guard().as_mut() {
            s.approvals.max_snapshots = max_snapshots;
            s.approvals.max_invalidated = max_invalidated;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_fail_meta_substr_for_test(&self, substr: Option<&str>) {
        if let Some(s) = self.guard().as_ref() {
            s.store.set_fail_meta_substr_for_test(substr);
        }
    }

    fn guard(&self) -> MutexGuard<'_, Option<SessionInner>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(&self, f: impl FnOnce(&mut SessionInner) -> Result<T>) -> Result<T> {
        let mut guard = self.guard();
        let inner = guard.as_mut().ok_or(MobileError::Locked)?;
        f(inner)
    }

    /// Setup helper taking explicit `KdfParams` (used by fast Rust unit tests).
    pub fn setup_with_params(
        data_dir: &Path,
        passphrase: &str,
        device_name: &str,
        params: KdfParams,
    ) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase.to_owned());
        match passphrase_strength(&passphrase) {
            PassphraseStrength::TooShort => {
                return Err(MobileError::InvalidInput {
                    message: "passphrase must be at least 8 characters".into(),
                });
            }
            PassphraseStrength::Weak => {
                return Err(MobileError::InvalidInput {
                    message: "passphrase is too easy to guess".into(),
                });
            }
            PassphraseStrength::Fair | PassphraseStrength::Strong => {}
        }
        let clean = clean_name(device_name);
        let clean = if clean.is_empty() {
            "iPhone".into()
        } else {
            clean
        };
        let seed = random_key()?;
        let store = Arc::new(MobileStore::init(
            data_dir,
            passphrase.as_bytes(),
            &seed,
            params,
        )?);
        let engine = Engine::create(
            Box::new(SharedMobileStore(store.clone())),
            Box::new(WallClock),
            &clean,
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(SessionInner {
                store,
                engine,
                approvals: ApprovalState::new(),
            })),
        }))
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Initializes a new device store in `data_dir` protected by Argon2id (`64 MiB`).
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn setup(data_dir: String, passphrase: String, device_name: String) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        Self::setup_with_params(
            Path::new(&data_dir),
            &passphrase,
            &device_name,
            KdfParams::DEFAULT,
        )
    }

    /// Unlocks an existing store in `data_dir` with the master passphrase.
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_passphrase(data_dir: String, passphrase: String) -> Result<Arc<Self>> {
        let passphrase = Zeroizing::new(passphrase);
        let store = Arc::new(MobileStore::unlock_passphrase(
            Path::new(&data_dir),
            passphrase.as_bytes(),
        )?);
        let engine = Engine::open(
            Box::new(SharedMobileStore(store.clone())),
            Box::new(WallClock),
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(SessionInner {
                store,
                engine,
                approvals: ApprovalState::new(),
            })),
        }))
    }

    /// Unlocks an existing store in `data_dir` with the 32-byte wrapping key
    /// released from iOS Keychain (`.biometryCurrentSet` / Face ID).
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn unlock_biometric(data_dir: String, wrapping_key: Vec<u8>) -> Result<Arc<Self>> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        let store = Arc::new(MobileStore::unlock_biometric(
            Path::new(&data_dir),
            &wrapping_key,
        )?);
        let engine = Engine::open(
            Box::new(SharedMobileStore(store.clone())),
            Box::new(WallClock),
        )
        .map_err(MobileError::from_anyhow)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(SessionInner {
                store,
                engine,
                approvals: ApprovalState::new(),
            })),
        }))
    }

    /// Deterministically drops and zeroizes `Engine`, `MobileStore`, `DeviceRoot`,
    /// `seed`, `EpochKeyring`s, and `CapTable` in place.
    pub fn lock(&self) {
        if let Some(mut inner) = self.guard().take() {
            inner.engine.lock();
            inner.approvals.clear();
        }
    }

    pub fn is_locked(&self) -> bool {
        self.guard().is_none()
    }

    pub fn device_id(&self) -> Result<String> {
        self.with(|s| Ok(s.engine.id.to_string()))
    }

    pub fn device_name(&self) -> Result<String> {
        self.with(|s| Ok(s.engine.meta.device_name.clone()))
    }

    pub fn check_passphrase(&self, passphrase: String) -> Result<bool> {
        let passphrase = Zeroizing::new(passphrase);
        self.with(|s| Ok(s.store.verify_passphrase(passphrase.as_bytes())))
    }

    /// Enrolls a fresh 32-byte biometric slot key bound to `token`. Swift stores
    /// the returned `wrapping_key` inside Keychain with `.biometryCurrentSet`.
    pub fn enroll_biometric(&self, token: Vec<u8>) -> Result<MobileBiometricEnrollment> {
        self.with(|s| {
            let key = s.store.enroll_biometric(&token)?;
            Ok(MobileBiometricEnrollment {
                wrapping_key: key.to_vec(),
                token,
            })
        })
    }

    pub fn biometric_token(&self) -> Result<Option<Vec<u8>>> {
        self.with(|s| s.store.biometric_token())
    }

    pub fn clear_biometric(&self) -> Result<bool> {
        self.with(|s| s.store.clear_biometric())
    }

    // --- Vault, Device & Remote Management ---

    pub fn list_vaults(&self) -> Result<Vec<MobileVaultInfo>> {
        self.with(vaults::list_vaults)
    }

    pub fn create_vault(&self, name: String) -> Result<MobileVaultCreated> {
        self.with(|s| vaults::create_vault(s, &name))
    }

    pub fn rename_vault(&self, vault: String, new_name: String) -> Result<MobileVaultInfo> {
        self.with(|s| vaults::rename_vault(s, &vault, &new_name))
    }

    pub fn set_default_vault(&self, vault: String) -> Result<MobileVaultInfo> {
        self.with(|s| vaults::set_default_vault(s, &vault))
    }

    pub fn list_devices(&self, vault: Option<String>) -> Result<Vec<MobileDeviceInfo>> {
        self.with(|s| vaults::list_devices(s, vault.as_deref()))
    }

    pub fn remove_device(
        &self,
        vault: Option<String>,
        device: String,
        stolen: bool,
        since_unix: Option<u64>,
    ) -> Result<()> {
        self.with(|s| vaults::remove_device(s, vault.as_deref(), &device, stolen, since_unix))
    }

    pub fn confirm_reinstated_device(&self, vault: Option<String>, device: String) -> Result<()> {
        self.with(|s| vaults::confirm_reinstated_device(s, vault.as_deref(), &device))
    }

    pub fn rotate_recovery_kit(
        &self,
        vault: Option<String>,
        current_words: String,
    ) -> Result<String> {
        let words = Zeroizing::new(current_words);
        self.with(|s| vaults::rotate_recovery_kit(s, vault.as_deref(), &words))
    }

    pub fn get_remote(&self, vault: Option<String>) -> Result<Option<MobileRemoteInfo>> {
        self.with(|s| vaults::get_remote(s, vault.as_deref()))
    }

    pub fn set_remote(
        &self,
        vault: Option<String>,
        config: MobileRemoteConfig,
    ) -> Result<MobileRemoteInfo> {
        self.with(|s| vaults::set_remote(s, vault.as_deref(), config))
    }

    pub fn remove_remote(&self, vault: Option<String>) -> Result<()> {
        self.with(|s| vaults::remove_remote(s, vault.as_deref()))
    }

    /// Disaster recovery from 24-word recovery kit + blind remote (`recover`).
    pub fn recover_vault(
        &self,
        vault_id: String,
        words: String,
        config: MobileRemoteConfig,
    ) -> Result<MobileVaultInfo> {
        let words = Zeroizing::new(words);
        self.with(|s| vaults::recover_vault(s, &vault_id, &words, config))
    }

    // --- Item CRUD, TOTP & Password Health ---

    pub fn list_items(
        &self,
        vault: Option<String>,
        query: Vec<String>,
        kind: Option<String>,
        tags: Vec<String>,
        favorites_only: bool,
        deleted: bool,
    ) -> Result<Vec<MobileItemSummary>> {
        self.with(|s| {
            items::list_items(
                s,
                vault.as_deref(),
                &query,
                kind.as_deref(),
                &tags,
                favorites_only,
                deleted,
            )
        })
    }

    /// Secret-free AutoFill identities across all active, unparked vaults.
    pub fn list_autofill_identities(&self) -> Result<Vec<MobileAutofillIdentity>> {
        self.with(|s| Ok(items::list_autofill_identities(s)))
    }

    pub fn list_tags(&self, vault: Option<String>) -> Result<Vec<MobileTagCount>> {
        self.with(|s| items::list_tags(s, vault.as_deref()))
    }

    pub fn get_item(
        &self,
        vault: Option<String>,
        item_id_or_query: String,
        deleted: bool,
    ) -> Result<MobileItemDetail> {
        self.with(|s| items::detail_of(s, vault.as_deref(), &item_id_or_query, deleted))
    }

    pub fn item_totp(
        &self,
        vault: Option<String>,
        item_id_or_query: String,
        now_unix_ms: u64,
    ) -> Result<MobileTotp> {
        self.with(|s| items::item_totp(s, vault.as_deref(), &item_id_or_query, now_unix_ms))
    }

    pub fn create_item(
        &self,
        vault: Option<String>,
        kind: String,
        name: Option<String>,
        fields: Vec<MobileFieldInput>,
        favorite: bool,
        tags: Vec<String>,
    ) -> Result<MobileItemDetail> {
        self.with(|s| items::create_item(s, vault.as_deref(), &kind, name, fields, favorite, tags))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic item update mirrors Engine::set_with"
    )]
    pub fn update_item(
        &self,
        vault: Option<String>,
        item_id: String,
        name: Option<String>,
        set_fields: Vec<MobileFieldInput>,
        unset_fields: Vec<String>,
        favorite: Option<bool>,
        add_tags: Vec<String>,
        remove_tags: Vec<String>,
    ) -> Result<MobileItemDetail> {
        self.with(|s| {
            items::update_item(
                s,
                vault.as_deref(),
                &item_id,
                name,
                set_fields,
                &unset_fields,
                favorite,
                &add_tags,
                &remove_tags,
            )
        })
    }

    pub fn delete_item(&self, vault: Option<String>, item_id: String) -> Result<MobileItemSummary> {
        self.with(|s| items::delete_item(s, vault.as_deref(), &item_id))
    }

    pub fn restore_item(&self, vault: Option<String>, item_id: String) -> Result<MobileItemDetail> {
        self.with(|s| items::restore_item(s, vault.as_deref(), &item_id))
    }

    pub fn health_report(&self, vault: Option<String>) -> Result<MobileHealthReport> {
        self.with(|s| items::compute_health(s, vault.as_deref()))
    }

    pub fn ignore_health_finding(
        &self,
        vault: Option<String>,
        item_id: String,
        finding_kind: String,
        ignored: bool,
    ) -> Result<MobileHealthReport> {
        self.with(|s| {
            items::ignore_health_finding(s, vault.as_deref(), &item_id, &finding_kind, ignored)
        })
    }

    // --- AutoFill Repack & Outbox Drain + Remote Sync ---

    pub fn repack_for_autofill(
        &self,
        vault: Option<String>,
        now_unix: u64,
    ) -> Result<MobileRepackResult> {
        let now = resolve_now(now_unix);
        self.with(|s| outbox::repack_for_autofill(s, vault.as_deref(), now))
    }

    pub fn sync_and_repack(
        &self,
        vault: Option<String>,
        now_unix: u64,
    ) -> Result<MobileSyncReport> {
        let now = resolve_now(now_unix);
        self.with(|s| outbox::sync_and_repack(s, vault.as_deref(), now))
    }

    // --- QR Device Pairing ---

    pub fn inspect_qr_invite(
        &self,
        qr_payload: String,
        now_unix: u64,
    ) -> Result<MobilePairPreview> {
        let now = resolve_now(now_unix);
        let _ = self.device_id()?;
        run_async(pair::inspect_invite(&qr_payload, now))
    }

    pub fn accept_qr_invite(&self, qr_payload: String, now_unix: u64) -> Result<MobileVaultInfo> {
        let now = resolve_now(now_unix);
        self.with(|s| {
            let vid = run_async(pair::accept_invite(&mut s.engine, &qr_payload, now))?;
            drop(outbox::repack_vault(s, vid, now));
            vaults::vault_info_of(s, s.engine.vault_info(&vid))
        })
    }

    // --- Cross-Device Approvals ---

    pub fn poll_pending_approvals(&self, now_unix: u64) -> Result<Vec<MobilePendingApproval>> {
        let now = resolve_now(now_unix);
        self.with(|s| run_async(approve::poll_pending(&s.engine, &mut s.approvals, now)))
    }

    pub fn decide_approval(
        &self,
        req_id: String,
        allow: bool,
        allow_session: bool,
        chosen: Vec<MobileApprovalChoice>,
        uv_verified: bool,
        now_unix: u64,
    ) -> Result<()> {
        let now = resolve_now(now_unix);
        self.with(|s| {
            run_async(approve::decide(
                &s.engine,
                &mut s.approvals,
                approve::DecideInput {
                    req_id_hex: &req_id,
                    allow,
                    allow_session,
                    chosen: &chosen,
                    uv_verified,
                    now_unix: now,
                },
            ))
        })
    }
}
