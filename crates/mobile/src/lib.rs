//! Deadbolt v2's full-member mobile core (`deadbolt-mobile`).
//!
//! `Deadbolt.app` links `deadbolt-mobile` (`ffi` feature) to hold unlocked v2
//! vaults (`K_e`, `D_sign`, `D_kem`), edit items, sync with blind S3/R2/WebDAV
//! remotes or directly over iroh (`deadbolt/sync/1`), pair via `dbjoin1:` QR
//! invites or four-word iroh codes (`deadbolt/pair/4`), answer cross-device
//! agent approvals behind Face ID over mailboxes or `deadbolt/approve/1`, and
//! drain `DeadboltAutoFill.appex`'s `DBOX` outbox into signed `DBF2` frames
//! before repacking `gen-<n>.pack` + a 30-day `ViewerKeyBundle`.
//!
//! Pure Rust with zero UIKit/Security.framework FFI inside Rust so workspace
//! tests run natively on Linux and macOS and cross-compile cleanly to
//! `aarch64-apple-ios` and `aarch64-apple-ios-sim`.

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();

pub mod approve;
pub mod import;
mod net;
pub mod otp;
pub mod pair;
pub mod remote;
mod session;
pub mod store;
mod types;

#[cfg(test)]
mod tests;

use std::path::Path;

use deadbolt_core::health::{PassphraseStrength, passphrase_strength};
use deadbolt_core::listing::{KINDS, primary_field};
use deadbolt_core::{schema, site_password};
use deadbolt_engine::ssh_keys::{self, KeyKind};

pub use import::*;
pub use net::{MobilePairingHandle, MobilePendingJoin, MobileSyncSchedule};
pub use otp::*;
pub use session::MobileSession;
pub use store::KdfParams;
pub use types::*;

/// Whether `data_dir` holds an initialized Deadbolt v2 mobile device store.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_is_initialized(data_dir: String) -> bool {
    store::is_initialized(Path::new(&data_dir))
}

/// Crash-safe, idempotent migration moving `device/` and private vault logs
/// (`members.log`, `wal-*.log`, `local-*.sealed`, `blob/`) from `shared_dir`
/// into `private_dir` while leaving `vaults.json`, `v/<id>/gen-<n>.pack`, and
/// `v/<id>/outbox/` intact in `shared_dir`.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_migrate_to_split(
    private_dir: String,
    shared_dir: String,
) -> Result<bool, MobileError> {
    store::migrate_to_split(Path::new(&private_dir), Path::new(&shared_dir))
}

/// Returns the opaque token enrolled alongside `biometric.slot` while locked,
/// or `None` if Face ID quick unlock is not enrolled.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_biometric_token(data_dir: String) -> Result<Option<Vec<u8>>, MobileError> {
    store::biometric_token_at(Path::new(&data_dir))
}

/// Removes `biometric.slot` while locked (for example if `LAContext` reports a
/// biometry-changed error and falls back to passphrase).
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_clear_biometric(data_dir: String) -> Result<bool, MobileError> {
    store::clear_biometric_at(Path::new(&data_dir))
}

/// Promotes a pending biometric slot to `.slot` and prunes older slots while
/// locked (e.g. if the session locked immediately after Keychain save).
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_commit_biometric(data_dir: String, slot_id: u64) -> Result<(), MobileError> {
    store::commit_biometric_at(Path::new(&data_dir), slot_id)
}

/// Deletes an uncommitted pending biometric slot while locked (never deleting
/// an already-committed `.slot`).
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_rollback_biometric(data_dir: String, slot_id: u64) -> Result<bool, MobileError> {
    store::rollback_biometric_at(Path::new(&data_dir), slot_id)
}

/// Evaluates a candidate master passphrase's strength (`zxcvbn` + minimum length)
/// before onboarding accepts it.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_check_passphrase_strength(passphrase: String) -> MobilePassphraseCheck {
    let passphrase = zeroize::Zeroizing::new(passphrase);
    let (valid, score, summary) = match passphrase_strength(&passphrase) {
        PassphraseStrength::TooShort => (false, 0, "At least 8 characters required".into()),
        PassphraseStrength::Weak => (false, 1, "Too easy to guess; add another word".into()),
        PassphraseStrength::Fair => (true, 2, "Fair passphrase".into()),
        PassphraseStrength::Strong => (true, 4, "Strong passphrase".into()),
    };
    MobilePassphraseCheck {
        valid,
        score,
        summary,
    }
}

/// Generates a random password of `length` (8..=256), optionally honoring
/// `url`'s site-specific character rules. Needs no unlocked session.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_generate_password(
    length: u32,
    symbols: bool,
    url: Option<String>,
) -> Result<String, MobileError> {
    let pw =
        site_password::generate_for_url(url.as_deref(), length as usize, symbols).map_err(|e| {
            MobileError::InvalidInput {
                message: e.to_string(),
            }
        })?;
    Ok(pw.to_string())
}

/// Generates a fresh `ed25519` or `ecdsa-p256` SSH key pair without requiring
/// an unlocked vault yet.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_generate_ssh_key(
    kind: String,
    comment: Option<String>,
) -> Result<MobileSshGenerated, MobileError> {
    let alg = match kind.trim().to_ascii_lowercase().as_str() {
        "ed25519" => KeyKind::Ed25519,
        "ecdsa-p256" | "p256" => KeyKind::EcdsaP256,
        other => {
            return Err(MobileError::InvalidInput {
                message: format!("unsupported SSH key kind {other:?}; use ed25519 or ecdsa-p256"),
            });
        }
    };
    let generated =
        ssh_keys::generate(alg, comment.as_deref()).map_err(|e| MobileError::InvalidInput {
            message: e.to_string(),
        })?;
    Ok(MobileSshGenerated {
        private_key: generated.private_key.to_string(),
        public_key: generated.public_key,
        fingerprint: generated.fingerprint,
        comment: generated.comment,
    })
}

/// Returns all 18 built-in Deadbolt item schemas in canonical UI display order
/// so SwiftUI forms render accurate field types, requirements, and labels.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_item_schemas() -> Vec<MobileItemSchema> {
    KINDS
        .iter()
        .filter_map(|(kind, singular, plural)| {
            let s = schema(kind)?;
            let fields = s
                .fields
                .iter()
                .map(|f| MobileFieldSchema {
                    name: f.name.to_owned(),
                    kind: f.kind.as_str().to_owned(),
                    required: f.required,
                    multiline: f.multiline,
                })
                .collect();
            Some(MobileItemSchema {
                kind: (*kind).to_owned(),
                singular: (*singular).to_owned(),
                plural: (*plural).to_owned(),
                primary_field: primary_field(kind).map(str::to_owned),
                fields,
            })
        })
        .collect()
}
