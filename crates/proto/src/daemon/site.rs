//! Sites: the logins saved for one, what a page or a macOS AutoFill service
//! asks of it, and the values a fill returns. Never a secret the caller
//! didn't ask for.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::Secret;

/// How macOS `AuthenticationServices` names the service asking for a fill
/// (`ASCredentialServiceIdentifier`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutofillService {
    pub identifier: String,
    pub kind: AutofillServiceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutofillServiceKind {
    Domain,
    Url,
    /// `ASCredentialServiceIdentifierTypeApp` (macOS 26.2+): an app bundle id
    /// with no web domain of its own.
    App,
}

/// One `ASPasswordCredentialIdentity` entry for `ASCredentialIdentityStore`.
/// Never carries a password or vault/item title.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordIdentity {
    pub domain: String,
    pub username: String,
    pub record_id: String,
    pub rank: i64,
}

/// One `ASPasskeyCredentialIdentity` entry for `ASCredentialIdentityStore`.
/// Never carries the private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyIdentity {
    pub rp_id: String,
    pub username: String,
    /// Base64url.
    pub credential_id: String,
    /// Base64url.
    pub user_handle: String,
    pub record_id: String,
    pub rank: i64,
}

/// One `ASOneTimeCodeCredentialIdentity` entry (macOS 15+) for
/// `ASCredentialIdentityStore`. Never carries the OTP seed or code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeCodeIdentity {
    pub domain: String,
    pub label: String,
    pub record_id: String,
    pub rank: i64,
}
/// What a site asks of user verification in a passkey ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "UserVerification")]
pub enum Verify {
    Required,
    Preferred,
    Discouraged,
}

/// A passkey saved for a relying party, without its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePasskey {
    pub passkey: LoginRef,
    /// The name of its vault.
    pub vault: String,
    /// Base64url.
    pub credential_id: String,
    pub username: Option<String>,
    /// `YYYY-MM-DD`.
    pub created: Option<String>,
}

/// What a page asks of a new password: its fields' `passwordrules` (the
/// confirm field's too, when it differs), the fields' `minlength` and
/// `maxlength` (with their `pattern`s' lengths), the characters their
/// `pattern`s take, and the character sets those patterns' lookaheads
/// require one of each of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteField {
    pub rules: Option<String>,
    #[serde(default)]
    pub confirm_rules: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub allowed: Option<String>,
    #[serde(default)]
    pub required: Vec<String>,
}

/// A password submitted on a web page: as the page had it, or the pending
/// one `site-generate` made for the page's origin, by its id, which the daemon
/// fills in itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PagePassword {
    Typed(Secret),
    Generated(String),
}

/// One login, unambiguously: its vault's id and its item id.
///
/// As text it is `<vault>:<item>`, the ref the browser extension holds: 64 lowercase hex
/// digits, a colon, 32 more. [`Display`](std::fmt::Display) writes that and
/// [`FromStr`](std::str::FromStr) reads only that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRef {
    pub vault: String,
    pub item: String,
}

impl std::fmt::Display for LoginRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.vault, self.item)
    }
}

/// Text that isn't a [`LoginRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLoginRef;

impl std::fmt::Display for InvalidLoginRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid ref")
    }
}

impl std::error::Error for InvalidLoginRef {}

impl std::str::FromStr for LoginRef {
    type Err = InvalidLoginRef;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hex = |s: &str, len: usize| {
            s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        match text.split_once(':') {
            Some((vault, item)) if hex(vault, 64) && hex(item, 32) => Ok(Self {
                vault: vault.into(),
                item: item.into(),
            }),
            _ => Err(InvalidLoginRef),
        }
    }
}
/// A value autofill can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "Want")]
pub enum Fill {
    Username,
    Password,
    /// The current one-time code.
    Totp,
}

/// A login saved for a site, without values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteLogin {
    pub login: LoginRef,
    /// The name of its vault.
    pub vault: String,
    pub title: String,
    pub username: Option<String>,
    pub has_password: bool,
    pub has_otp: bool,
    /// The login's URLs that match the site; others are left out.
    pub urls: Vec<String>,
    /// How the site is signed in to with another account, if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
    /// The form the user taught it for the page's exact origin
    /// (`deadbolt_core::site::recipe`), as JSON: only a login of the page's
    /// own site, never one of a site sharing its credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
}

/// A "Sign in with Google" login: the provider and, if the login it signs
/// in with is in one of the user's vaults, that login's username, else its
/// title. Never any other value of that login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SignIn {
    /// The provider's id (`google`, see
    /// [`crate::daemon::SIGN_IN_PROVIDERS`]) or, for one
    /// this version doesn't know, its name as given.
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub account: Option<String>,
}
/// What a fill asked for and the login has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SiteValues {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub password: Option<Secret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub totp: Option<Secret>,
}

/// How a login typed into a page compares with the saved ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[ts(rename = "CheckStatus")]
pub enum SiteStatus {
    /// No saved login for the site has that username.
    New,
    /// Saved, with another password.
    Update,
    /// Saved with that password.
    Same,
}
