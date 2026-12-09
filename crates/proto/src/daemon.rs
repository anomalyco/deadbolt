//! The control protocol between the CLI and the daemon.
//!
//! Line-delimited JSON over the daemon's Unix socket, one request per
//! connection:
//!
//! ```text
//! client -> daemon  Request   {"v":1,"cmd":"...",...}
//! daemon -> client  Message*  {"type":"event",...}         join only
//! client -> daemon  Answer    {"answer":true,"passphrase":"…"}   after an event that asks
//! daemon -> client  Message   {"type":"ok",...} | {"type":"error",...}   final
//! ```
//!
//! Only `joined` with `passphrase` set asks for an answer: the passphrase for a
//! device that isn't set up yet. A client hanging up cancels a pending
//! `join`/`pair`, and discards a joined vault still waiting for its passphrase.
//!
//! `watch` keeps the connection open and streams what changed:
//!
//! ```text
//! client -> daemon  Request   {"v":13,"cmd":"watch","app":false}
//! daemon -> client  Message*  {"type":"change","change":"watching"}   first
//!                             {"type":"change","change":"items","vault":"…"}
//! daemon -> client  Message   {"type":"ok","reply":{"reply":"done"}}   after "stopping"
//! ```
//!
//! Changes name what changed, never values: clients refetch. They are
//! coalesced, so a burst (a sync batch, an import) arrives as one change per
//! vault. A watcher that can't keep up gets `resync`, or is dropped if it
//! stops reading. The stream ends when the client hangs up or the daemon stops.
//!
//! The desktop app's main window watches with `app` set. `app-activate` (a
//! second launch) reaches the most recent such watcher as an `activate`
//! change, so the running app comes forward instead of a second one starting.
//!
//! `status` and `stop` are answered whatever `v` says, so a client can always
//! find and replace a daemon of an older protocol. They are the only messages
//! exchanged between different builds, so `Request` and `Status` must stay
//! readable by older and newer ones.

mod ask;
mod caller;
mod command;
mod health;
mod items;
mod login;
mod reference;
mod remote;
mod reports;
mod resolve;
mod send;
mod site;
mod status;
mod wire;

#[cfg(test)]
mod tests;

pub use ask::{
    AskBroker, AskCandidate, AskConfirm, AskDecision, AskPrompt, AskPromptItem, AskTargetSpec,
    CanonicalDestination, ChosenTarget, display_destination_host, parse_destination,
    parse_destinations, sanitize_untrusted_text,
};
pub use caller::{
    ActivityEntry, ActivityItem, Ancestor, AppAction, CallerClass, CallerInfo, Check, Outcome,
    Signature, Tier, UNVERIFIED_LINUX,
};
pub use command::{Command, Policy, Request, TraceParent};
pub use health::{
    Finding, FindingKind, HealthCounts, HealthPeer, HealthReport, ItemHealth, PassphraseStrength,
    RiskLevel, WeakReason, audited_password_field, passphrase_strength,
};
pub use items::{
    CARD_FORM_FIELDS, CARD_VERIFIED_FIELDS, ExportFile, FieldInfo, FieldInput, FormCard,
    FormIdentity, FormKind, IDENTITY_FORM_FIELDS, ItemInfo, KINDS, SIGN_IN_PROVIDERS, SshKeyKind,
    TagCount, code_field, noun, primary_field, sign_in_name, sign_in_provider,
};
pub use login::{
    BrowserLogin, CandidateState, FillReason, FillState, FillStatus, LoginCandidate, LoginReport,
};
pub use reference::{Reference, SCHEME};
pub use remote::{ParkedReason, RemoteInfo, RemoteInput, RemoteReport, VaultState};
pub use reports::{Code, ImportReport, ImportSource, ImportVaultReport, SignInCounts, Tally};
pub use resolve::{Purpose, ResolvedSecret};
pub use send::{SendInfo, SendState, SenderInfo};
pub use site::{
    AutofillService, AutofillServiceKind, Fill, InvalidLoginRef, LoginRef, OneTimeCodeIdentity,
    PagePassword, PasskeyIdentity, PasswordIdentity, SignIn, SiteField, SiteLogin, SitePasskey,
    SiteStatus, SiteValues, Verify,
};
pub use status::{
    DEFAULT_CLIPBOARD_CLEAR_SECS, DEFAULT_SESSION_PASSPHRASE_AFTER_SECS,
    DEFAULT_TOUCH_ID_PASSPHRASE_AFTER_SECS, DEFAULT_UNLOCK_TIMEOUT_SECS, DeviceInfo,
    MAX_SESSION_PASSPHRASE_AFTER_SECS, PeerSync, Status, UnlockMethod, UpdateInfo, VaultInfo,
};
pub use wire::{
    Answer, BrowserProfileInfo, Change, CreatedVault, ErrorCode, Event, Message, MigratedVault,
    QrConfirmEvent, QrPairMode, QrReadyEvent, Reply, Secret,
};

// `tests.rs` reads these through `super::*`.
#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::DAEMON_PROTOCOL_VERSION as PROTOCOL_VERSION;

/// The longest line the daemon reads, large enough for `import` of a big export.
pub const MAX_LINE: usize = 64 * 1024 * 1024;

/// The longest line the daemon reads on the macOS AutoFill App Group socket.
pub const MAX_AUTOFILL_LINE: usize = 64 * 1024;

/// The macOS AutoFill socket's name in the App Group container
/// (`~/Library/Group Containers/<TEAM_ID>.anomaly.deadbolt/s`), short for
/// `sun_path`.
pub const AUTOFILL_SOCKET: &str = "s";

/// An error the daemon reports (`Message::Error`): its code, and the message
/// shown as is.
#[derive(Debug)]
pub struct DaemonError {
    pub code: ErrorCode,
    pub message: String,
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DaemonError {}
