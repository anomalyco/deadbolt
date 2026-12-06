//! Agent- and script-requested credential use (`deadbolt ask`):
//!
//! - One active prompt at a time (identical asks coalesce; distinct concurrent
//!   asks fail fast with `ErrorCode::Busy`).
//! - 60-second timeout; 60-second silent cooldown on explicit `Deny` (never on
//!   `Cancel` / click-away / timeout).
//! - Vault-as-profile (`auto_approve_vaults` in `config.toml`) brokers silently
//!   while unlocked, still never revealing values and still writing Activity.
//! - `⌘⏎ Allow 15m` caches an in-memory lease keyed by caller session, daemon
//!   session epoch, and daemon-computed canonical scope + resolved item ids,
//!   wiped immediately when Deadbolt locks.
//! - Dual-plane cross-device fan-out (`deadbolt/approve/1` P2P + `<vault>/a/...`
//!   blind mailbox) with ephemeral `X25519Wrap` response sealing, active v2
//!   membership verification, and mandatory Touch ID user verification on remote
//!   approvals.

mod fanout;
mod flow;
mod fuzzy;
mod hub;
mod remote_box;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_core::{
    VaultId,
    approve::{SignedRequest, WithdrawReason},
    v2,
};
use deadbolt_engine::secrets::{find, named, reference_of};
use deadbolt_net::PeerAddr;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::AbortOnDrop;
use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    AskBroker, AskCandidate, AskDecision, AskPrompt, AskTargetSpec, CallerClass, CallerInfo, Check,
    ChosenTarget, Reference, Reply, ResolvedSecret, Verify,
};

use hub::*;

/// How long an `Ask` waits for the person to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// Silent cooldown for the same canonical scope after an explicit `Deny`.
pub const DENY_COOLDOWN: Duration = Duration::from_secs(60);
/// Lifetime of an in-memory `⌘⏎ Allow 15m` broker session lease (wiped on lock).
pub const SESSION_LEASE: Duration = Duration::from_secs(15 * 60);
/// Maximum references one `ask` may name.
const MAX_REFS: usize = 32;
/// Maximum displayed length of an untrusted `purpose` string.
const MAX_PURPOSE_CHARS: usize = 140;
/// How long to wait for a newly spawned `deadbolt-ui --ask-host` to attach.
const APP_ATTACH_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AskKey {
    caller: String,
    scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedTarget {
    vault: String,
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
struct RemoteGranted {
    secrets: Vec<ResolvedSecret>,
    targets: Vec<ResolvedTarget>,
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
    targets: Option<Vec<ResolvedTarget>>,
    chosen: Vec<ChosenTarget>,
    remote_granted: Option<RemoteGranted>,
}

impl Settled {
    const CANCELLED: Self = Self {
        outcome: Outcome::Cancelled,
        targets: None,
        chosen: Vec::new(),
        remote_granted: None,
    };
}

/// Ephemeral outbound cross-device approval state held only in RAM while open.
#[derive(Clone)]
struct OutFlight {
    signed: SignedRequest,
    req_hash: [u8; 32],
    kem_sk: Arc<v2::KemSecret>,
    peers: Vec<PeerAddr>,
}

/// Incoming cross-device approval prompt waiting on local user verification.
#[derive(Clone)]
struct IncomingRemote {
    signed: SignedRequest,
    req_hash: [u8; 32],
    origin_peer: Option<PeerAddr>,
    origin_name: String,
    shared_vaults: Vec<VaultId>,
    expected_targets: Option<Vec<ResolvedTarget>>,
    deciding: bool,
}

struct ActiveAsk {
    id: String,
    key: AskKey,
    locked_start: bool,
    targets: Option<Vec<ResolvedTarget>>,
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
        self.tx.send_replace(Some(Settled {
            outcome,
            targets: self.targets,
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
    bg_task: Mutex<Option<AbortOnDrop>>,
}

impl Default for AskHub {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            unlocked: watch::channel(0).0,
            mailbox_wake: Notify::new(),
            bg_task: Mutex::default(),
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

pub(super) fn canonical_scope(parsed: &[Reference], destination: &str, carried: &str) -> String {
    let mut canonical_refs: Vec<String> = parsed.iter().map(ToString::to_string).collect();
    canonical_refs.sort();
    canonical_refs.dedup();
    let mut hasher = blake3::Hasher::new();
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
        .map(|c| {
            if deadbolt_core::approve::is_unsafe_display_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return fallback.into();
    }
    trimmed.chars().take(max_chars).collect()
}

pub(super) fn locked_service_label(parsed: &[Reference]) -> String {
    let mut names: Vec<String> = Vec::new();
    for r in parsed {
        let name = clean_text(&r.item, 80, "credential");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    match names.as_slice() {
        [] => "credential".into(),
        [one] => one.clone(),
        [first, ..] => format!("{first} ({} items)", names.len()),
    }
}
