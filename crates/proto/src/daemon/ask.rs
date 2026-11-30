//! Agent- and script-requested credential use (`deadbolt ask`): the request
//! describes one scoped use (never a raw reveal), the Quick Panel shows a
//! canonical prompt, and only Deadbolt's desktop app may answer it.

use serde::{Deserialize, Serialize};

/// One brokered credential use: resolved references are handed only to the
/// hardened `deadbolt ask` parent, which pipes them into `deadbolt broker` and
/// spawns the child with placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskBroker {
    /// `deadbolt://` references required by the validated route specs.
    pub refs: Vec<String>,
    /// Canonical destination summary shown on the confirmation card (e.g.
    /// `api.openai.com/v1`).
    pub destination: String,
    /// How the credential is carried (e.g. `Bearer header`, `x-api-key header`,
    /// `AWS SigV4`).
    pub carried: String,
    /// Short command summary (e.g. `python eval.py`).
    pub command: String,
    /// Canonical route fingerprint used for coalescing, 60s deny cooldown, and
    /// 15-minute in-memory session leases.
    pub scope: String,
}

/// What `deadbolt ask` asks the daemon for. Raw secret reveals are
/// unrepresentable here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AskNeed {
    Broker(AskBroker),
}

/// What Deadbolt's Quick Panel renders for a pending `Ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskPrompt {
    /// Random hex id identifying this pending ask.
    pub id: String,
    /// Best-effort caller breadcrumb from kernel process ancestry.
    pub caller: String,
    /// Untrusted short purpose string, displayed quoted.
    pub purpose: String,
    /// Item title (or destination while locked).
    pub service: String,
    /// Vault name (empty while locked).
    pub vault: String,
    /// Canonical upstream destination shown on the card.
    pub destination: String,
    /// How the credential is carried (`Bearer header`, `AWS SigV4`, …).
    pub carried: String,
    /// Command that will run with placeholders.
    pub command: String,
    /// Whole seconds until the ask expires.
    pub expires_secs: u32,
    /// Whether the card offers `⌘⏎ Allow 15m` alongside `⏎ Allow once`.
    #[serde(default)]
    pub allow_session: bool,
}

/// How the person answered a pending `Ask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AskDecision {
    AllowOnce,
    AllowSession,
    Deny,
}
