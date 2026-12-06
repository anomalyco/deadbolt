//! Agent- and script-requested credential use (`deadbolt ask`):
//!
//! - One active prompt at a time (identical asks coalesce while preserving each
//!   waiter's exact reference order; distinct concurrent asks fail fast with
//!   `ErrorCode::Busy`).
//! - 60-second timeout; 60-second silent cooldown on explicit `Deny` (never on
//!   `Cancel` / click-away / timeout).
//! - Vault-as-profile (`auto_approve_vaults` in `config.toml`) brokers silently
//!   while unlocked, still never revealing values and still writing Activity.
//! - `⌘⏎ Allow 15m` caches an in-memory lease keyed by caller session, daemon
//!   session epoch, and full untruncated canonical scope + resolved item ids,
//!   wiped immediately when Deadbolt locks.
//! - Dual-plane cross-device fan-out (`deadbolt/approve/1` active-member P2P +
//!   `<vault>/a/...` blind mailbox) with single-owner `X25519Wrap` response
//!   sealing, atomic active v2 membership verification, signed remote `Deny`,
//!   and mandatory Touch ID user verification on remote `Allow`.
//!
//! Lock ordering: `Daemon::session` is ALWAYS acquired before `AskHub::state`.

mod fanout;
mod flow;
mod fuzzy;
mod hub;
mod incoming;
mod remote_box;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_core::{
    DeviceId, VaultId,
    approve::{
        MAX_SPECS, SignedRequest, WithdrawReason, is_unsafe_display_char, parse_destinations,
    },
    v2,
};
use deadbolt_engine::secrets::find;
use deadbolt_net::PeerAddr;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::AbortOnDrop;
use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    AskBroker, AskCandidate, AskDecision, AskPrompt, AskPromptItem, AskTargetSpec, CallerClass,
    CallerInfo, Check, ChosenTarget, Reference, Reply, ResolvedSecret, Verify,
};

use hub::*;

/// How long an `Ask` waits for the person to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// Silent cooldown for the same canonical scope after an explicit `Deny`.
pub const DENY_COOLDOWN: Duration = Duration::from_secs(60);
/// Lifetime of an in-memory `⌘⏎ Allow 15m` broker session lease (wiped on lock).
pub const SESSION_LEASE: Duration = Duration::from_secs(15 * 60);
/// Maximum references / specs one `ask` may name.
const MAX_REFS: usize = MAX_SPECS;
/// Maximum displayed length of an untrusted `purpose` string.
const MAX_PURPOSE_CHARS: usize = 140;
/// How long to wait for a newly spawned `deadbolt-ui --ask-host` to attach.
const APP_ATTACH_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AskKey {
    caller: String,
    scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ResolvedTarget {
    vault: VaultId,
    item_id: String,
    field: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaseEntry {
    until: Instant,
    epoch: u64,
    targets: Vec<ResolvedTarget>,
}

#[derive(Debug, Clone)]
struct RemoteGrantItem {
    vault_id: VaultId,
    spec_ref: Option<Reference>,
    secret: ResolvedSecret,
    target: ResolvedTarget,
}

#[derive(Debug, Clone)]
struct RemoteGranted {
    approver: DeviceId,
    items: Vec<RemoteGrantItem>,
    session_epoch: u64,
    lease: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Decided(AskDecision),
    AutoApproved,
    Cancelled,
}

/// How an ask ended, with the item targets its card named when it did.
#[derive(Debug, Clone)]
struct Settled {
    outcome: Outcome,
    expected: Option<Vec<(Reference, ResolvedTarget)>>,
    chosen: Vec<ChosenTarget>,
    remote_granted: Option<RemoteGranted>,
}

impl Settled {
    const CANCELLED: Self = Self {
        outcome: Outcome::Cancelled,
        expected: None,
        chosen: Vec::new(),
        remote_granted: None,
    };
}

#[derive(Clone)]
pub(super) struct CancelSignal(watch::Sender<bool>);

impl CancelSignal {
    pub(super) fn new() -> Self {
        Self(watch::channel(false).0)
    }

    pub(super) fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub(super) fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    pub(super) async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        drop(rx.wait_for(|&c| c).await);
    }
}

/// Public-only flight handle exposed to network/mailbox tasks (never holds `KemSecret`).
#[derive(Clone)]
pub(super) struct OutFlightMeta {
    pub signed: SignedRequest,
    pub req_hash: [u8; 32],
    pub peers: Vec<PeerAddr>,
    pub expires_at: Instant,
    pub cancel: CancelSignal,
    pub publish_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

/// Single-owner outbound cross-device approval state held ONLY inside `ActiveAsk`.
/// Dropping `ActiveAsk` zeroizes `kem_sk` immediately in place.
struct OutFlight {
    meta: OutFlightMeta,
    origin_epoch: u64,
    kem_sk: v2::KemSecret,
}

/// Incoming cross-device approval prompt waiting on local user decision.
#[derive(Clone)]
struct IncomingRemote {
    signed: SignedRequest,
    req_hash: [u8; 32],
    origin_peer: Option<PeerAddr>,
    origin_name: String,
    shared_vaults: Vec<VaultId>,
    source_mailbox: Option<VaultId>,
    expected_targets: Option<Vec<(Reference, ResolvedTarget)>>,
    deciding: bool,
    _expiry_timer: Arc<AbortOnDrop>,
}

struct ActiveAsk {
    id: String,
    key: AskKey,
    locked_start: bool,
    expected: Option<Vec<(Reference, ResolvedTarget)>>,
    tx: watch::Sender<Option<Settled>>,
    rx: watch::Receiver<Option<Settled>>,
    waiters: usize,
    candidates: Vec<AskCandidate>,
    chosen: Vec<ChosenTarget>,
    out_flight: Option<OutFlight>,
    incoming_remote: Option<IncomingRemote>,
}

impl ActiveAsk {
    fn settle(self, outcome: Outcome, remote_granted: Option<RemoteGranted>) {
        if let Some(flight) = &self.out_flight {
            flight.meta.cancel.cancel();
        }
        self.tx.send_replace(Some(Settled {
            outcome,
            expected: self.expected,
            chosen: self.chosen,
            remote_granted,
        }));
    }
}

#[derive(Default)]
struct AskState {
    active: Option<ActiveAsk>,
    denied_until: HashMap<String, Instant>,
    leases: HashMap<AskKey, LeaseEntry>,
    seen_remote: HashSet<[u8; 32]>,
}

/// Coordinates pending `Ask` prompts, deny cooldowns, 15m leases, and remote fan-out.
pub(super) struct AskHub {
    state: Mutex<AskState>,
    unlocked: watch::Sender<u64>,
    mailbox_wake: Notify,
    pub(super) mailbox_cursor: AtomicUsize,
    bg_tasks: Mutex<Vec<AbortOnDrop>>,
}

impl Default for AskHub {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            unlocked: watch::channel(0).0,
            mailbox_wake: Notify::new(),
            mailbox_cursor: AtomicUsize::new(0),
            bg_tasks: Mutex::default(),
        }
    }
}

pub(in crate::daemon) fn may_decide_ask(caller: &CallerInfo) -> bool {
    if matches!(
        caller.class,
        CallerClass::BrowserHost | CallerClass::AutoFill
    ) {
        return false;
    }
    if caller.class == CallerClass::App || cfg!(any(test, debug_assertions)) {
        return true;
    }
    match caller.check {
        Check::Signature | Check::None => false,
        Check::Unverified => caller
            .program
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "deadbolt-ui" || name == "Deadbolt"),
    }
}

fn is_wrapper_process(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "deadbolt" | "sh" | "zsh" | "bash" | "dash" | "fish" | "nu" | "env"
    )
}

fn is_system_root(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "launchd" | "systemd" | "init" | "login" | "sshd" | "sshd-session"
    )
}

fn app_bundle_name(path: &str) -> Option<&str> {
    path.split('/').find_map(|seg| seg.strip_suffix(".app"))
}

pub(super) fn caller_display(caller: &CallerInfo) -> String {
    let primary = caller
        .ancestry
        .iter()
        .find(|a| !is_wrapper_process(&a.name) && !is_system_root(&a.name))
        .or_else(|| {
            caller
                .ancestry
                .iter()
                .find(|a| !a.name.eq_ignore_ascii_case("deadbolt") && !is_system_root(&a.name))
        });
    let raw = match primary {
        Some(a) => match a.path.as_deref().and_then(app_bundle_name) {
            Some(bundle) => bundle.to_string(),
            None if a.name.eq_ignore_ascii_case("opencode-cli")
                || a.name.eq_ignore_ascii_case("opencode") =>
            {
                "OpenCode".to_string()
            }
            None => a.name.clone(),
        },
        None => caller.label.clone(),
    };
    let base = clean_text(&raw, 64, "Local process");
    if caller.check == Check::Unverified && !base.contains("unverified") {
        format!("{base} · unverified")
    } else {
        base
    }
}

pub(super) fn caller_session_key(caller: &CallerInfo) -> String {
    let anchor = caller
        .ancestry
        .iter()
        .find(|a| !is_wrapper_process(&a.name) && !is_system_root(&a.name));
    match (anchor, &caller.tty) {
        (Some(a), Some(tty)) => format!("{}|{tty}", a.path.as_deref().unwrap_or(&a.name)),
        (Some(a), None) => format!("{}|pid:{}", a.path.as_deref().unwrap_or(&a.name), a.pid),
        (None, Some(tty)) => format!("{}|{tty}", caller.label),
        (None, None) => format!("{}|pid:{:?}", caller.label, caller.pid),
    }
}

/// Validates untruncated broker text fields at ingress (rejecting oversized or
/// control/format-tainted inputs rather than silently truncating into collisions).
pub(super) fn validate_broker_input(
    refs: &[Reference],
    destination: &str,
    carried: &str,
    command: &str,
    purpose: &str,
    vault: Option<&str>,
) -> Result<(Vec<deadbolt_core::approve::CanonicalDestination>, String)> {
    if destination.len() > 2048
        || carried.len() > 256
        || command.len() > 4096
        || purpose.len() > 1024
        || vault.is_some_and(|v| v.len() > 256 || v.trim().is_empty())
    {
        bail!("broker request field exceeds size limit");
    }
    if carried.chars().any(is_unsafe_display_char)
        || vault.is_some_and(|v| v.chars().any(is_unsafe_display_char))
    {
        bail!("broker request field contains invalid characters");
    }
    for r in refs {
        if r.vault.as_deref().is_some_and(|v| {
            v.trim().is_empty() || v.len() > 256 || v.chars().any(is_unsafe_display_char)
        }) || r.item.trim().is_empty()
            || r.item.len() > 256
            || r.item.chars().any(is_unsafe_display_char)
            || r.field.trim().is_empty()
            || r.field.len() > 128
            || r.field.chars().any(is_unsafe_display_char)
        {
            bail!("broker reference component is invalid or exceeds size limit");
        }
    }
    let dests =
        parse_destinations(destination).map_err(|_| anyhow!("invalid broker destination"))?;
    let canonical_dest = dests
        .iter()
        .map(|d| d.canonical.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Ok((dests, canonical_dest))
}

pub(super) fn canonical_scope(parsed: &[Reference], destination: &str, carried: &str) -> String {
    let mut canonical_refs: Vec<String> = parsed.iter().map(ToString::to_string).collect();
    canonical_refs.sort();
    canonical_refs.dedup();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"exact\0");
    hasher.update(destination.as_bytes());
    hasher.update(b"\0");
    hasher.update(carried.as_bytes());
    for r in &canonical_refs {
        hasher.update(b"\0");
        hasher.update(r.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

pub(super) fn clean_text(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if is_unsafe_display_char(c) { ' ' } else { c })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return fallback.into();
    }
    trimmed.chars().take(max_chars).collect()
}

pub(super) fn locked_service_label(
    parsed: &[Reference],
) -> (String, Vec<String>, Vec<AskPromptItem>) {
    let mut seen_items = HashSet::new();
    let mut seen_targets = HashSet::new();
    let mut raw_names: Vec<String> = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut items: Vec<AskPromptItem> = Vec::new();
    for r in parsed {
        if seen_items.insert((r.vault.as_deref(), r.item.as_str())) {
            raw_names.push(clean_text(&r.item, 80, "credential"));
        }
        let field = clean_text(&r.field, 64, "credential");
        if !fields.contains(&field) {
            fields.push(field.clone());
        }
        if seen_targets.insert((r.vault.as_deref(), r.item.as_str(), r.field.as_str()))
            && items.len() < MAX_SPECS
        {
            let title = match &r.vault {
                Some(v) => format!(
                    "{} · {}",
                    clean_text(&r.item, 54, "credential"),
                    clean_text(v, 20, "vault")
                ),
                None => clean_text(&r.item, 80, "credential"),
            };
            items.push(AskPromptItem { title, field });
        }
    }
    let label = match raw_names.as_slice() {
        [] => "credential".into(),
        [one] => one.clone(),
        [first, ..] => format!(
            "{} ({} items)",
            clean_text(first, 60, "credential"),
            raw_names.len()
        ),
    };
    (label, fields, items)
}

pub(super) fn dedup_refs(parsed: &[Reference]) -> Vec<Reference> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in parsed {
        if seen.insert(r.to_string()) {
            out.push(r.clone());
        }
    }
    out
}

fn sorted_unique_targets(targets: impl IntoIterator<Item = ResolvedTarget>) -> Vec<ResolvedTarget> {
    targets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
