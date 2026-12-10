//! What the viewer shows and fills, projected from a pack's Head and
//! Secret records (`deadbolt_core::v2::pack`: each item's canonical CRDT
//! registers, the secret ones in the Secret).
//!
//! ```text
//! ViewerHit    {item_id, title, username, urls, passkey…, has_password, has_totp}   from Head
//! ViewerSecret {item_id, password, totp, passkey {credential_id, user_handle, private_key}} from Secret
//! keys = "item\0" || item id 16       one per item
//!        "site\0" || registrable domain of each saved URL
//!        "rp\0"   || passkey rp id
//! ```
//!
//! Both records carry the item id, and a reader checks it: a record the
//! index points at for the wrong item is refused, not shown. Passkey private
//! keys stay inside `crates/viewer` in `Zeroizing` memory and never cross FFI.

use std::fmt;

use deadbolt_core::site;
use deadbolt_core::totp::Totp;
use deadbolt_core::v2::pack::{ItemHead, ItemSecret};
use deadbolt_core::webauthn;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, ViewerError};

/// What a picker or `ASCredentialIdentityStore` shows for one item: its Head
/// record. No secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct ViewerHit {
    /// 32 lowercase hex digits.
    pub item_id: String,
    pub title: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub passkey_rp_id: Option<String>,
    /// Decoded raw WebAuthn credential ID bytes.
    #[serde(default)]
    pub passkey_credential_id: Option<Vec<u8>>,
    /// Decoded raw WebAuthn user handle bytes.
    #[serde(default)]
    pub passkey_user_handle: Option<Vec<u8>>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub has_totp: bool,
}

/// Current TOTP code and countdown metadata for one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct ViewerTotp {
    pub code: String,
    pub period: u32,
    pub remaining_secs: u32,
}

/// WebAuthn ES256 assertion signed inside Rust `Zeroizing` memory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct ViewerPasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER-encoded P-256 ECDSA signature over `authenticator_data || client_data_hash`.
    pub signature: Vec<u8>,
}

/// WebAuthn ES256 passkey registration generated inside Rust `Zeroizing` memory
/// and durably sealed into `outbox/<id>.wrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Record))]
pub struct ViewerPasskeyCreated {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
    /// 32 lowercase hex digits — the permanent item ID once drained by the app.
    pub item_id: String,
}

/// A passkey's private material. Crate-private and wiped on drop; `Debug` shows
/// the credential ID only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewerPasskey {
    /// Base64url.
    pub credential_id: String,
    /// Base64url.
    pub user_handle: String,
    /// Base64url PKCS#8 of the P-256 key.
    pub private_key: Zeroizing<String>,
}

impl fmt::Debug for ViewerPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewerPasskey")
            .field("credential_id", &self.credential_id)
            .finish_non_exhaustive()
    }
}

/// One item's Secret record: what a password/TOTP fill needs. Wiped on drop;
/// `Debug` shows which fields are set, never their values, and the passkey
/// private key is never exported across FFI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct ViewerSecret {
    pub item_id: String,
    #[serde(default)]
    pub password: Option<Zeroizing<String>>,
    /// A TOTP secret, as `otpauth://` or bare base32.
    #[serde(default)]
    pub totp: Option<Zeroizing<String>>,
    #[serde(default)]
    pub(crate) passkey: Option<ViewerPasskey>,
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl ViewerSecret {
    /// The TOTP code at `now_unix`, if the item has a TOTP secret.
    pub fn totp_code(&self, now_unix: u64) -> Result<Option<String>> {
        Ok(self.totp(now_unix)?.map(|t| t.code))
    }

    /// The TOTP code, period, and remaining validity seconds at `now_unix`.
    pub fn totp(&self, now_unix: u64) -> Result<Option<ViewerTotp>> {
        let Some(secret) = &self.totp else {
            return Ok(None);
        };
        let totp = Totp::parse(secret).map_err(|err| ViewerError::corrupt(err.to_string()))?;
        let period = u32::try_from(totp.period()).unwrap_or(30);
        let valid_until = totp.valid_until(now_unix);
        let remaining_secs = u32::try_from(valid_until.saturating_sub(now_unix))
            .unwrap_or(period)
            .max(1);
        Ok(Some(ViewerTotp {
            code: totp.code(now_unix),
            period,
            remaining_secs,
        }))
    }
}

impl fmt::Debug for ViewerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewerSecret")
            .field("item_id", &self.item_id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("totp", &self.totp.as_ref().map(|_| "<redacted>"))
            .field("passkey", &self.passkey)
            .finish()
    }
}

/// The index key an item is filed under by id.
pub fn item_key(id: &[u8; 16]) -> Vec<u8> {
    [b"item\0".as_slice(), id].concat()
}

/// The index key for a site (a registrable domain).
pub fn site_key(domain: &str) -> Vec<u8> {
    [b"site\0".as_slice(), domain.as_bytes()].concat()
}

/// The index key for a passkey's relying party id.
pub fn rp_key(rp_id: &str) -> Vec<u8> {
    [b"rp\0".as_slice(), rp_id.as_bytes()].concat()
}

/// The sites a Head is filed under: the registrable domain of each saved
/// URL, and every site sharing its credentials by core's rule, so a login
/// saved on `twitter.com` is filed and offered on `x.com` too.
pub(crate) fn sites_of(hit: &ViewerHit) -> Vec<String> {
    let mut out: Vec<String> = hit
        .urls
        .iter()
        .filter_map(|url| site::url_site(url))
        .collect();
    for url in &hit.urls {
        out.extend(site::shared_sites(url));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The winning values of a Head's public fields of type `url`, in name order.
fn urls_of(head: &ItemHead) -> Vec<String> {
    head.fields
        .keys()
        .filter_map(|name| head.value(name))
        .filter(|v| v.kind == "url")
        .map(|v| v.value.clone())
        .collect()
}

impl ViewerHit {
    /// What a picker shows for the item a Head record holds; `None` for a
    /// deleted item, one never created, or a non-autofill kind.
    pub fn from_head(head: &ItemHead) -> Option<Self> {
        let kind = head.kind()?;
        if head.deleted()
            || !matches!(kind, "login" | "passkey")
            || head
                .fields
                .contains_key(deadbolt_core::PushRegistration::FIELD)
            || head
                .secret_fields
                .contains_key(deadbolt_core::PushRegistration::FIELD)
        {
            return None;
        }
        let text = |name: &str| head.value(name).map(|v| v.value.clone());
        let passkey = kind == "passkey";
        let rp_id = passkey
            .then(|| text("rp-id"))
            .flatten()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let title = text("@name")
            .filter(|name| !name.is_empty())
            .or_else(|| {
                if passkey {
                    rp_id.clone()
                } else {
                    text("url").map(|url| deadbolt_core::listing::host(&url))
                }
                .filter(|value| !value.is_empty())
            })
            .or_else(|| text("username").filter(|name| !name.is_empty()))
            .unwrap_or_else(|| kind.to_owned());
        let decode_b64 = |name: &str| {
            text(name)
                .filter(|s| !s.is_empty())
                .and_then(|s| webauthn::unb64(&s).ok())
        };
        Some(Self {
            item_id: head.id.to_string(),
            title,
            username: text("username"),
            // Only logins match saved URLs; passkeys match their relying party.
            urls: if kind == "login" {
                urls_of(head)
            } else {
                Vec::new()
            },
            passkey_rp_id: rp_id,
            passkey_credential_id: passkey.then(|| decode_b64("credential-id")).flatten(),
            passkey_user_handle: passkey.then(|| decode_b64("user-handle")).flatten(),
            has_password: head
                .secret_fields
                .get("password")
                .is_some_and(|kind| !kind.is_empty()),
            has_totp: head.secret_fields.values().any(|kind| kind == "otp"),
        })
    }
}

impl ViewerSecret {
    /// What a fill needs from a Secret record.
    pub fn from_record(secret: &ItemSecret) -> Self {
        let value = |name: &str| secret.value(name).map(|v| Zeroizing::new(v.value.clone()));
        // Core's rule (`autofill::otp`): the field named `otp`, else the
        // first field of that kind.
        let totp = secret
            .value("otp")
            .filter(|v| v.kind == "otp")
            .or_else(|| {
                secret
                    .fields
                    .keys()
                    .filter_map(|name| secret.value(name))
                    .find(|v| v.kind == "otp")
            })
            .map(|v| Zeroizing::new(v.value.clone()));
        let passkey = match (value("private-key"), secret.fill.get("credential-id")) {
            (Some(private_key), Some(credential_id)) => Some(ViewerPasskey {
                credential_id: credential_id.clone(),
                user_handle: secret.fill.get("user-handle").cloned().unwrap_or_default(),
                private_key,
            }),
            _ => None,
        };
        Self {
            item_id: secret.id.to_string(),
            password: value("password"),
            totp,
            passkey,
        }
    }
}

/// Every key the index files an item's Head under.
pub(crate) fn keys_of(id: &[u8; 16], hit: Option<&ViewerHit>) -> crate::Result<Vec<Vec<u8>>> {
    let mut keys = vec![item_key(id)];
    let Some(hit) = hit else {
        return Ok(keys);
    };
    keys.extend(sites_of(hit).iter().map(|domain| site_key(domain)));
    if let Some(rp_id) = &hit.passkey_rp_id
        && let Ok(rp_id) = site::valid_rp_id(rp_id)
    {
        keys.push(rp_key(&rp_id));
    }
    Ok(keys)
}
