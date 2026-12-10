//! Confirmation flow for `deadbolt ask`: a script or agent requests one scoped
//! brokered credential use, the daemon resolves item metadata (if unlocked) and
//! shows a canonical prompt, and only Deadbolt's desktop app (or an unlocked
//! member device with biometric verification) may answer it.

pub use deadbolt_core::approve::{
    AskTargetSpec, CanonicalDestination, display_destination_host, parse_destination,
    parse_destinations, sanitize_untrusted_text,
};
use serde::{Deserialize, Serialize};

/// One brokered credential use: resolved references are handed only to the
/// hardened `deadbolt ask` parent, which pipes them into `deadbolt broker` and
/// drops them before spawning the child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskBroker {
    /// `deadbolt://` references required by the validated route specs.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Fuzzy targets, resolved only inside the approval UI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<AskTargetSpec>,
    /// Optional vault name or id scoping fuzzy candidate search.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Canonical destination summary shown on the confirmation card (e.g.
    /// `api.openai.com/v1`).
    pub destination: String,
    /// How the secret is carried (`Bearer header`, `x-api-key header`,
    /// `AWS SigV4 (us-east-1/s3)`).
    pub carried: String,
    /// Short display summary of the command that will run with placeholders.
    pub command: String,
}

/// What the Quick Panel's confirmation card shows for a pending `Ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskPrompt {
    /// Random hex id identifying this pending ask.
    pub id: String,
    /// Verified device name when incoming from another vault member (`None` for local).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_device: Option<String>,
    /// True when answering signs a cross-device `ApprovalResponse`; `Allow`
    /// then requires interactive Touch ID / user verification.
    #[serde(default)]
    pub remote: bool,
    /// True while this prompt is a locked-start placeholder awaiting vault
    /// unlock and post-unlock resolution before `Allow` may be decided.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
    /// Ranked candidate items for fuzzy prompts (displayed strictly in approval UI).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<AskCandidate>,
    /// Best-effort caller breadcrumb from kernel process ancestry (or remote envelope).
    pub caller: String,
    /// Untrusted short purpose string, displayed quoted when non-empty.
    pub purpose: String,
    /// Item title(s) when unlocked, or cleaned item name(s) from the reference
    /// while locked.
    pub service: String,
    /// Every exact `(item title, field)` the prompt names (up to `MAX_SPECS = 32`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<AskPromptItem>,
    /// Vault name(s), empty while locked.
    pub vault: String,
    /// Canonical upstream destination (`api.openai.com/v1`).
    pub destination: String,
    /// How the credential is carried (`Bearer header`, …).
    pub carried: String,
    /// Command that will receive placeholders.
    pub command: String,
    /// Seconds remaining until the prompt expires on its own.
    pub expires_secs: u32,
    /// A yes-or-no approval that hands out no credential (connecting a
    /// browser profile), shown as this says instead of as a brokered secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<AskConfirm>,
}

/// The words of an approval card that brokers nothing. The daemon writes
/// all of them; the app offers only `allow` and Deny (never a 15-minute
/// lease).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskConfirm {
    /// The headline ("Connect Brave Browser · profile 1a2b3c").
    pub title: String,
    /// What allowing it does, under the facts.
    pub note: String,
    /// The allow button ("Connect").
    pub allow: String,
    /// Saved login username on a single-login `browser-fill` card, shown only
    /// inside Deadbolt's approval UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Saved URL host when the login matched across a sibling subdomain or
    /// shared-credential domain (e.g. `chaseonline.chase.com` on `secure.chase.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_host: Option<String>,
    /// Sign-in request id when Deadbolt's card can bring the pinned browser
    /// tab forward (`Open tab`) without approving or dismissing the prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_tab: Option<String>,
}

/// How the person answered (or dismissed) an `Ask` card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AskDecision {
    /// Broker this single invocation (`⏎`).
    AllowOnce,
    /// Broker this invocation and remember an in-memory 15-minute lease for
    /// identical `(caller session, canonical scope, item id)` (`⌘⏎` / `⌃⏎`).
    AllowSession,
    /// Explicit refusal (`esc`): starts a 60-second silent cooldown for the
    /// same canonical scope.
    Deny,
    /// Passive dismissal (click-away, window close, ⇧⌘Space, timeout): clears
    /// the slot immediately with no cooldown.
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChosenTarget {
    pub vault: String,
    pub item_id: String,
    pub field: String,
}

/// One resolved `(item title, field)` pair shown on an exact approval card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskPromptItem {
    pub title: String,
    pub field: String,
}

/// Only app-authenticated watchers receive candidate metadata; never returned to callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskCandidate {
    pub target: ChosenTarget,
    pub title: String,
    pub vault_name: String,
    /// Optional disambiguating subtitle (such as a saved login's username on
    /// a multi-login `browser-fill` card).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}
