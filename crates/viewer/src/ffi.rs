//! The UniFFI surface the iOS Credential Provider extension calls.
//!
//! Swift reads the bundle from the Keychain, opens a [`ViewerHandle`] on the
//! App Group's vault directory, and asks it for hits, fills and passkey
//! assertions/registrations. Passkey private keys NEVER cross into Swift.

use std::path::PathBuf;
use std::sync::Arc;

use deadbolt_core::{ItemId, VaultId};
use deadbolt_pack::FsBlocks;
use deadbolt_pack::blocks::FsReader;
use zeroize::Zeroizing;

use crate::bundle::ViewerKeyBundle;
use crate::error::Result;
use crate::item::{
    ViewerHit, ViewerPasskeyAssertion, ViewerPasskeyCreated, ViewerSecret, ViewerTotp,
};
use crate::outbox::{OutboxMutation, queue_save};
use crate::password::{
    GeneratedPasswordCandidate, PasswordGenerationRequest, generate_password,
    generate_password_candidates,
};
use crate::reader::{NewViewerPasskey, PackViewer};

/// A login the user chose to save from the extension. Swift's copy of the
/// password is its own; the viewer moves it into wiped memory at once.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutboxLogin {
    pub url: String,
    pub username: String,
    pub password: String,
    #[uniffi(default = None)]
    pub title: Option<String>,
    #[uniffi(default = None)]
    pub target_item_id: Option<String>,
}

impl std::fmt::Debug for OutboxLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxLogin")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

/// Receipt for a durable login save.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct QueuedLogin {
    pub entry_name: String,
    /// The new item's ID if the drain creates a login. A successful targeted update
    /// keeps the existing target's ID instead.
    pub created_item_id: String,
}

/// Parameters from `ASPasskeyCredentialRequest` for registering a new ES256
/// passkey inside the extension and sealing it into `outbox/`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct OutboxPasskeyRequest {
    pub rp_id: String,
    pub username: String,
    pub user_handle: Vec<u8>,
    pub client_data_hash: Vec<u8>,
    #[uniffi(default = None)]
    pub display_name: Option<String>,
    #[uniffi(default = None)]
    pub title: Option<String>,
    #[uniffi(default = [])]
    pub exclude_credentials: Vec<Vec<u8>>,
}

/// One pack generation, open in the extension.
#[derive(uniffi::Object)]
pub struct ViewerHandle {
    viewer: PackViewer<FsReader>,
    dir: PathBuf,
}

#[uniffi::export]
impl ViewerHandle {
    /// Opens the vault directory `vault_dir` with the Keychain bundle's bytes.
    #[uniffi::constructor]
    pub fn open(vault_dir: String, bundle: Vec<u8>, now_unix: u64) -> Result<Arc<Self>> {
        let bundle = Zeroizing::new(bundle);
        let bundle = ViewerKeyBundle::decode(&bundle)?;
        let dir = PathBuf::from(vault_dir);
        let viewer = PackViewer::open_dir(&dir, &bundle, now_unix)?;
        Ok(Arc::new(Self { viewer, dir }))
    }

    pub fn generation(&self) -> u64 {
        self.viewer.generation()
    }

    pub fn expires_unix(&self) -> u64 {
        self.viewer.expires_unix()
    }

    pub fn item_count(&self) -> u64 {
        self.viewer.item_count() as u64
    }

    /// All live logins and passkeys in this pack, sorted cleanly for
    /// `ASCredentialIdentityStore` registration or manual search.
    pub fn list(&self) -> Result<Vec<ViewerHit>> {
        self.viewer.list()
    }

    /// Logins and passkeys on the site of a URL, host or domain.
    pub fn lookup_site(&self, query: String) -> Result<Vec<ViewerHit>> {
        self.viewer.lookup_site(&query)
    }

    /// Passkeys for one relying party id.
    pub fn lookup_rp(&self, rp_id: String) -> Result<Vec<ViewerHit>> {
        self.viewer.lookup_rp(&rp_id)
    }

    /// One item's Head, by its 32-hex-digit id (an `ASCredentialIdentity`'s
    /// record identifier).
    pub fn lookup_item(&self, item_id: String) -> Result<Option<ViewerHit>> {
        self.viewer.lookup_item(&item_id)
    }

    /// One item's secrets, after checking its Head is live and autofillable.
    pub fn fill_secret(&self, item_id: String) -> Result<Arc<ViewerSecret>> {
        self.viewer.fill_secret(&item_id).map(Arc::new)
    }

    /// Computes the TOTP code, period, and remaining validity seconds at `now_unix`.
    pub fn totp_code(&self, item_id: String, now_unix: u64) -> Result<Option<ViewerTotp>> {
        self.viewer.totp_code(&item_id, now_unix)
    }

    /// Signs a 32-byte `client_data_hash` inside Rust `Zeroizing` memory,
    /// queues a best-effort `TouchUsed` entry into `outbox/`, and returns the
    /// WebAuthn assertion without ever exposing the P-256 private key to Swift.
    pub fn sign_passkey(
        &self,
        item_id: String,
        rp_id: String,
        client_data_hash: Vec<u8>,
        verified: bool,
        now_ms: u64,
    ) -> Result<ViewerPasskeyAssertion> {
        let assertion = self
            .viewer
            .sign_passkey(&item_id, &rp_id, &client_data_hash, verified)?;
        if now_ms < (1 << 48) {
            drop(self.queue(
                &OutboxMutation::TouchUsed {
                    item_id: item_id.to_ascii_lowercase(),
                    used_unix: now_ms / 1000,
                },
                now_ms,
            ));
        }
        Ok(assertion)
    }

    /// Generates a fresh P-256 passkey and `none` attestation inside Rust
    /// `Zeroizing` memory, seals `SavePasskey` into `outbox/<id>.wrap` before
    /// returning, and never exposes the private key to Swift.
    pub fn create_passkey(
        &self,
        req: OutboxPasskeyRequest,
        verified: bool,
        now_ms: u64,
    ) -> Result<ViewerPasskeyCreated> {
        let (mutation, created) = self.viewer.prepare_passkey(NewViewerPasskey {
            rp_id: &req.rp_id,
            username: &req.username,
            display_name: req.display_name.as_deref(),
            user_handle: &req.user_handle,
            client_data_hash: &req.client_data_hash,
            exclude_credentials: &req.exclude_credentials,
            title: req.title,
            verified,
        })?;
        self.queue(&mutation, now_ms)?;
        Ok(created)
    }

    /// Queues a login at Unix milliseconds `now_ms`. Returns the entry's name.
    pub fn queue_login(&self, login: OutboxLogin, now_ms: u64) -> Result<String> {
        let OutboxLogin {
            url,
            username,
            password,
            title,
            target_item_id,
        } = login;
        self.queue(
            &OutboxMutation::SaveLogin {
                target_item_id,
                url,
                username,
                password: Zeroizing::new(password),
                title,
            },
            now_ms,
        )
    }

    /// Queues the login once and returns its outbox name and prospective creation ID.
    pub fn queue_login_with_item_id(&self, login: OutboxLogin, now_ms: u64) -> Result<QueuedLogin> {
        let entry_name = self.queue_login(login, now_ms)?;
        let vault = VaultId::from_bytes(*self.viewer.vault());
        let entry_id = crate::outbox::entry_id(&entry_name)?;
        Ok(QueuedLogin {
            entry_name,
            created_item_id: ItemId::from_outbox("login", &vault, &entry_id).to_string(),
        })
    }

    /// Records that an item was filled, for the app's "last used".
    pub fn touch_used(&self, item_id: String, used_unix: u64, now_ms: u64) -> Result<String> {
        let id = ItemId::from_hex(&item_id.to_ascii_lowercase())
            .ok_or_else(|| crate::error::ViewerError::invalid("an item id is 32 hex digits"))?;
        self.queue(
            &OutboxMutation::TouchUsed {
                item_id: id.to_string(),
                used_unix,
            },
            now_ms,
        )
    }
}

impl ViewerHandle {
    fn queue(&self, mutation: &OutboxMutation, now_ms: u64) -> Result<String> {
        self.viewer.ensure_live()?;
        let blocks = FsBlocks::open(&self.dir)?;
        let kem = deadbolt_core::v2::KemPublic::from_bytes(*self.viewer.device_kem());
        queue_save(&blocks, self.viewer.vault(), &kem, mutation, now_ms)
    }
}

#[uniffi::export]
impl ViewerSecret {
    pub fn item_id(&self) -> String {
        self.item_id.clone()
    }

    pub fn password(&self) -> Option<String> {
        self.password.as_ref().map(|p| p.to_string())
    }
}

/// Whether the Keychain bundle's bytes are malformed or past their expiry,
/// so Swift can ask the user to open the app before it shows a picker.
#[uniffi::export]
pub fn viewer_bundle_usable(bundle: Vec<u8>, now_unix: u64) -> bool {
    let bundle = Zeroizing::new(bundle);
    ViewerKeyBundle::decode(&bundle).is_ok_and(|bundle| !bundle.is_expired(now_unix))
}

/// Generates a random password of `length` (8..=256), optionally honoring
/// `url`'s site-specific character rules. Mirrors `mobile_generate_password`
/// without requiring an unlocked vault or KDF.
#[uniffi::export]
pub fn viewer_generate_password(length: u32, symbols: bool, url: Option<String>) -> Result<String> {
    generate_password(length, symbols, url.as_deref()).map(|pw| pw.to_string())
}

/// Generates strong / alphanumeric / passphrase password candidates in priority
/// order honoring the request's password rules (for iOS 26.2
/// `ASGeneratePasswordsRequest`). Needs no unlocked vault.
#[uniffi::export]
pub fn viewer_generate_password_candidates(
    req: PasswordGenerationRequest,
) -> Result<Vec<GeneratedPasswordCandidate>> {
    generate_password_candidates(&req)
}

#[cfg(test)]
mod tests {
    use deadbolt_pack::FsBlocks;
    use deadbolt_pack::objects::list_outbox;

    use super::*;
    use crate::error::ViewerError;
    use crate::tests::{EXPIRES, NOW, bundle_for, item_id, write_pack};

    #[test]
    fn queued_login_receipt_identifies_the_durable_save() {
        let dir = tempfile::tempdir().unwrap();
        let blocks = FsBlocks::open(dir.path()).unwrap();
        let bundle = bundle_for(&write_pack(&blocks, 1, 1));
        let handle = ViewerHandle {
            viewer: PackViewer::open_dir(dir.path(), &bundle, NOW)
                .unwrap()
                .with_clock(|| NOW),
            dir: dir.path().to_owned(),
        };
        let receipt = handle
            .queue_login_with_item_id(
                OutboxLogin {
                    url: "https://example.com".into(),
                    username: "alex".into(),
                    password: "pw".into(),
                    title: None,
                    target_item_id: None,
                },
                NOW * 1000,
            )
            .unwrap();
        assert_eq!(
            list_outbox(&blocks).unwrap(),
            std::slice::from_ref(&receipt.entry_name)
        );
        let id = crate::outbox::entry_id(&receipt.entry_name).unwrap();
        assert_eq!(
            receipt.created_item_id,
            ItemId::from_outbox("login", &VaultId::from_bytes(bundle.vault), &id).to_string()
        );
    }

    #[test]
    fn expired_viewer_handle_refuses_queue_login_and_touch_used() {
        let dir = tempfile::tempdir().unwrap();
        let blocks = FsBlocks::open(dir.path()).unwrap();
        let bundle = bundle_for(&write_pack(&blocks, 2, 1));
        let viewer = PackViewer::open_dir(dir.path(), &bundle, NOW)
            .unwrap()
            .with_clock(|| EXPIRES);
        let handle = ViewerHandle {
            viewer,
            dir: dir.path().to_path_buf(),
        };
        let expired = ViewerError::Expired {
            expires_unix: EXPIRES,
        };
        assert_eq!(
            handle
                .queue_login(
                    OutboxLogin {
                        target_item_id: None,
                        url: "https://example.com".into(),
                        username: "alex".into(),
                        password: "pw".into(),
                        title: None,
                    },
                    NOW * 1000,
                )
                .unwrap_err(),
            expired
        );
        assert_eq!(
            handle.touch_used(item_id(0), NOW, NOW * 1000).unwrap_err(),
            expired
        );
        assert!(list_outbox(&blocks).unwrap().is_empty());
    }
}
