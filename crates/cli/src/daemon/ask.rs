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

mod confirm;
mod fanout;
mod flow;
mod fuzzy;
mod hub;
mod incoming;
mod remote_box;
#[cfg(test)]
#[cfg(unix)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use deadbolt_core::{
    DeviceId, VaultId,
    approve::{
        MAX_CARRIED_BYTES, MAX_COMMAND_BYTES, MAX_DESTINATION_BYTES, MAX_NAME_BYTES,
        MAX_PURPOSE_BYTES, MAX_SPECS, SignedRequest, WithdrawReason, is_unsafe_display_char,
        parse_destinations, truncate_utf8, valid_text,
    },
    v2,
};
use deadbolt_engine::secrets::lookup;
use deadbolt_net::PeerAddr;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::AbortOnDrop;
use super::connection::Conversation;
use super::{Daemon, ErrorCode, fail};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    ActivityEntry, ActivityItem, AskBroker, AskCandidate, AskDecision, AskPrompt, AskPromptItem,
    AskTargetSpec, CallerClass, CallerInfo, Check, ChosenTarget, Outcome as ActivityOutcome,
    Reference, Reply, ResolvedSecret, Tier, Verify,
};

pub(in crate::daemon) use confirm::{Confirm, ConfirmSlot};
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
    locked_start: bool,
    expected: Option<Vec<(Reference, ResolvedTarget)>>,
    chosen: Vec<ChosenTarget>,
    remote_granted: Option<RemoteGranted>,
}

impl Settled {
    const CANCELLED: Self = Self {
        outcome: Outcome::Cancelled,
        locked_start: false,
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

/// Single-owner outbound cross-device approval state held ONLY inside `LocalAsk`.
/// Dropping it zeroizes `kem_sk` immediately in place.
struct OutFlight {
    meta: OutFlightMeta,
    origin_epoch: u64,
    kem_sk: v2::KemSecret,
}

/// What an incoming cross-device request carries into its decision.
#[derive(Clone)]
struct IncomingRemote {
    signed: SignedRequest,
    req_hash: [u8; 32],
    origin_peer: Option<PeerAddr>,
    origin_name: String,
    shared_vaults: Vec<VaultId>,
    source_mailbox: Option<VaultId>,
    expected_targets: Option<Vec<(Reference, ResolvedTarget)>>,
}

/// An ask a local agent or script is waiting on, possibly fanned out to peers.
struct LocalAsk {
    id: String,
    key: AskKey,
    locked_start: bool,
    expected: Option<Vec<(Reference, ResolvedTarget)>>,
    tx: watch::Sender<Option<Settled>>,
    waiters: usize,
    candidates: Vec<AskCandidate>,
    chosen: Vec<ChosenTarget>,
    flight: Option<OutFlight>,
}

impl LocalAsk {
    /// Settles every waiter and hands back the cancelled flight's public
    /// metadata; its `KemSecret` drops (and zeroizes) here.
    fn settle(mut self, outcome: Outcome, granted: Option<RemoteGranted>) -> Option<OutFlightMeta> {
        let meta = self.flight.take().map(|flight| {
            flight.meta.cancel.cancel();
            flight.meta
        });
        self.tx.send_replace(Some(Settled {
            outcome,
            locked_start: self.locked_start,
            expected: self.expected,
            chosen: self.chosen,
            remote_granted: granted,
        }));
        meta
    }
}

/// Another member's request, shown here for a local decision.
struct IncomingAsk {
    id: String,
    remote: IncomingRemote,
    candidates: Vec<AskCandidate>,
    deciding: bool,
    _expiry: AbortOnDrop,
}

/// The one prompt this device has open.
enum Active {
    Local(LocalAsk),
    Incoming(IncomingAsk),
}

#[derive(Default)]
struct AskState {
    active: Option<Active>,
    denied_until: HashMap<String, Instant>,
    leases: HashMap<AskKey, LeaseEntry>,
    /// Answered incoming request hashes and their `expires_unix`, so a replay
    /// is never shown twice while it could still verify.
    seen_remote: HashMap<[u8; 32], u64>,
}

/// Coordinates pending `Ask` prompts, deny cooldowns, 15m leases, and remote fan-out.
pub(super) struct AskHub {
    state: Mutex<AskState>,
    unlocked: watch::Sender<u64>,
    mailbox_wake: Notify,
    /// Earliest time the mailbox poller may next delete expired objects.
    gc_after: Mutex<Instant>,
    bg_tasks: Mutex<Vec<AbortOnDrop>>,
}

impl Default for AskHub {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            unlocked: watch::channel(0).0,
            mailbox_wake: Notify::new(),
            gc_after: Mutex::new(Instant::now()),
            bg_tasks: Mutex::default(),
        }
    }
}

/// The request fields an outbound cross-device ask signs.
struct Fanout {
    specs: Vec<AskTargetSpec>,
    destination: String,
    carried: String,
    command: String,
    caller: String,
    purpose: String,
}

/// The cleaned display fields every card for one ask shares.
struct Card {
    id: String,
    origin_device: Option<String>,
    caller: String,
    purpose: String,
    destination: String,
    carried: String,
    command: String,
    expires_secs: u32,
}

impl Card {
    fn new(
        id: &str,
        caller: &str,
        purpose: &str,
        destination: &str,
        carried: &str,
        command: &str,
    ) -> Self {
        Self {
            id: id.to_owned(),
            origin_device: None,
            caller: clean_text(caller, 80, "Local process"),
            purpose: clean_text(purpose, MAX_PURPOSE_CHARS, ""),
            destination: clean_text(destination, 160, "api"),
            carried: clean_text(carried, 64, "Bearer header"),
            command: clean_text(command, 160, "command"),
            expires_secs: ASK_TIMEOUT.as_secs() as u32,
        }
    }

    fn prompt(
        &self,
        service: String,
        items: Vec<AskPromptItem>,
        vault: String,
        candidates: Vec<AskCandidate>,
    ) -> AskPrompt {
        AskPrompt {
            id: self.id.clone(),
            origin_device: self.origin_device.clone(),
            remote: self.origin_device.is_some(),
            locked: false,
            candidates,
            caller: self.caller.clone(),
            purpose: self.purpose.clone(),
            service,
            items,
            vault,
            destination: self.destination.clone(),
            carried: self.carried.clone(),
            command: self.command.clone(),
            expires_secs: self.expires_secs,
            confirm: None,
        }
    }

    fn exact(&self, info: &ResolvedBroker) -> AskPrompt {
        self.prompt(
            info.service.clone(),
            info.items.clone(),
            info.vault.clone(),
            Vec::new(),
        )
    }

    fn choose(&self, candidates: Vec<AskCandidate>) -> AskPrompt {
        self.prompt(
            "Choose credential".into(),
            Vec::new(),
            String::new(),
            candidates,
        )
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
        Check::Unverified => caller.program.as_deref().is_some_and(is_sibling_ui_exe),
    }
}

fn is_sibling_ui_exe(peer_program: &str) -> bool {
    let Ok(own_exe) = crate::caller::own_exe() else {
        return false;
    };
    is_sibling_ui_exe_of(peer_program, &own_exe)
}

pub(super) fn is_sibling_ui_exe_of(peer_program: &str, own_exe: &Path) -> bool {
    const UI_EXE: &str = if cfg!(windows) {
        "deadbolt-ui.exe"
    } else {
        "deadbolt-ui"
    };
    let Some(dir) = own_exe.parent() else {
        return false;
    };
    let Ok(expected) = std::fs::canonicalize(dir.join(UI_EXE)) else {
        return false;
    };
    let Ok(actual) = std::fs::canonicalize(peer_program) else {
        return false;
    };
    #[cfg(windows)]
    {
        deadbolt_client::peer::windows::same_path(&actual, &expected)
    }
    #[cfg(not(windows))]
    {
        actual == expected
    }
}

fn is_wrapper_process(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "deadbolt"
            | "deadbolt.exe"
            | "sh"
            | "zsh"
            | "bash"
            | "dash"
            | "fish"
            | "nu"
            | "env"
            | "cmd"
            | "cmd.exe"
            | "pwsh"
            | "pwsh.exe"
            | "powershell"
            | "powershell.exe"
    )
}

fn is_system_root(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "launchd"
            | "systemd"
            | "init"
            | "login"
            | "sshd"
            | "sshd-session"
            | "explorer"
            | "explorer.exe"
            | "svchost.exe"
            | "services.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "userinit.exe"
            | "sihost.exe"
            | "taskhostw.exe"
            | "wmiprvse.exe"
            | "dllhost.exe"
    )
}

fn app_bundle_name(path: &str) -> Option<&str> {
    path.split('/').find_map(|seg| seg.strip_suffix(".app"))
}

fn friendly_process_name(name: &str) -> &str {
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "opencode" | "opencode-cli" | "opencode-pty"
    ) {
        "OpenCode"
    } else {
        name
    }
}

pub(super) fn caller_display(caller: &CallerInfo) -> String {
    let primary = caller
        .ancestry
        .iter()
        .find(|a| !is_wrapper_process(&a.name) && !is_system_root(&a.name))
        .or_else(|| {
            caller.ancestry.iter().find(|a| {
                !a.name.eq_ignore_ascii_case("deadbolt")
                    && !a.name.eq_ignore_ascii_case("deadbolt.exe")
                    && !is_system_root(&a.name)
            })
        });
    let raw = match primary {
        Some(a) => a
            .path
            .as_deref()
            .and_then(app_bundle_name)
            .unwrap_or_else(|| friendly_process_name(&a.name))
            .to_string(),
        None => friendly_process_name(&caller.label).to_string(),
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
        (None, None) => format!(
            "{}|pid:{:?}|v:{:?}",
            caller.label, caller.pid, caller.pid_version
        ),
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
    if destination.len() > MAX_DESTINATION_BYTES
        || command.len() > MAX_COMMAND_BYTES
        || purpose.len() > MAX_PURPOSE_BYTES
        || !valid_text(carried, MAX_CARRIED_BYTES, true)
        || vault.is_some_and(|v| !valid_text(v, MAX_NAME_BYTES, false))
    {
        bail!("broker request field is invalid or exceeds size limit");
    }
    if refs.iter().any(|r| exact_spec(r).validate().is_err()) {
        bail!("broker reference component is invalid or exceeds size limit");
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

fn exact_spec(r: &Reference) -> AskTargetSpec {
    AskTargetSpec::Exact {
        vault: r.vault.clone(),
        item: r.item.clone(),
        field: r.field.clone(),
    }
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

/// `clean_text` bounded by UTF-8 bytes on a char boundary, for signed wire
/// fields whose caps `deadbolt_core::approve` counts in bytes.
pub(super) fn wire_text(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let cleaned = clean_text(raw, usize::MAX, fallback);
    let cut = truncate_utf8(&cleaned, max_bytes).trim_end();
    if cut.is_empty() {
        truncate_utf8(fallback, max_bytes).to_owned()
    } else {
        cut.to_owned()
    }
}

/// The Activity entry for a cross-device answer: one row per item used, titled
/// with its destination, or the destination alone when none was.
fn remote_activity<'a>(
    caller: &str,
    time: u64,
    destination: &str,
    used: impl IntoIterator<Item = &'a ResolvedSecret>,
    outcome: ActivityOutcome,
) -> ActivityEntry {
    let mut fields = Vec::new();
    let mut items: Vec<ActivityItem> = used
        .into_iter()
        .map(|sec| {
            if !fields.contains(&sec.field) {
                fields.push(sec.field.clone());
            }
            ActivityItem {
                vault: Some(sec.vault.clone()),
                id: Some(sec.item.clone()),
                title: format!("{} · {destination}", sec.title),
            }
        })
        .collect();
    if items.is_empty() {
        items.push(ActivityItem {
            vault: None,
            id: None,
            title: destination.to_owned(),
        });
    }
    ActivityEntry {
        id: 0,
        time,
        caller: CallerInfo::unverified(caller),
        tier: Tier::Use,
        command: "ask".into(),
        items,
        fields,
        outcome,
        more: 0,
    }
}

/// `"Title"` for one distinct item, `"First (n items)"` for several.
fn service_label(titles: &[String]) -> String {
    match titles {
        [] => "credential".into(),
        [one] => clean_text(one, 80, "credential"),
        [first, ..] => format!(
            "{} ({} items)",
            clean_text(first, 60, "credential"),
            titles.len()
        ),
    }
}

/// The card a locked ask shows from its references alone.
pub(super) fn locked_service_label(parsed: &[Reference]) -> (String, Vec<AskPromptItem>) {
    let mut seen_items = HashSet::new();
    let mut seen_targets = HashSet::new();
    let mut names = Vec::new();
    let mut items = Vec::new();
    for r in parsed {
        if seen_items.insert((r.vault.as_deref(), r.item.as_str())) {
            names.push(r.item.clone());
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
            let field = clean_text(&r.field, 64, "credential");
            items.push(AskPromptItem { title, field });
        }
    }
    (service_label(&names), items)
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

#[cfg(test)]
mod windows_policy_tests {
    use super::*;

    #[test]
    fn windows_shells_and_explorer_are_classified_for_lease_isolation() {
        for wrapper in [
            "deadbolt",
            "deadbolt.exe",
            "cmd",
            "cmd.exe",
            "pwsh",
            "pwsh.exe",
            "powershell",
            "powershell.exe",
        ] {
            assert!(is_wrapper_process(wrapper), "expected wrapper: {wrapper}");
        }
        for root in [
            "explorer",
            "explorer.exe",
            "Explorer.EXE",
            "svchost.exe",
            "services.exe",
            "wininit.exe",
            "winlogon.exe",
            "userinit.exe",
            "sihost.exe",
            "taskhostw.exe",
            "wmiprvse.exe",
            "dllhost.exe",
        ] {
            assert!(is_system_root(root), "expected system root: {root}");
        }
        // Unrelated desktop processes launched from explorer.exe must not anchor
        // to explorer.exe and share 15-minute Allow leases.
        let mut caller_a = CallerInfo::unverified("app-a");
        caller_a.pid = 1000;
        caller_a.ancestry = vec![deadbolt_proto::daemon::Ancestor {
            pid: 100,
            name: "explorer.exe".into(),
            path: Some(r"C:\Windows\explorer.exe".into()),
        }];
        let mut caller_b = CallerInfo::unverified("app-b");
        caller_b.pid = 2000;
        caller_b.ancestry = caller_a.ancestry.clone();
        assert_ne!(
            caller_session_key(&caller_a),
            caller_session_key(&caller_b),
            "unrelated explorer.exe children must never share session lease keys"
        );
        // Same PID recycled with a different pid_version must never share a lease.
        let mut reused_a = CallerInfo::unverified("app-x");
        reused_a.pid = 4000;
        reused_a.pid_version = Some(100);
        let mut reused_b = CallerInfo::unverified("app-x");
        reused_b.pid = 4000;
        reused_b.pid_version = Some(200);
        assert_ne!(
            caller_session_key(&reused_a),
            caller_session_key(&reused_b),
            "recycled PID with distinct pid_version must not share session lease keys"
        );
    }

    #[test]
    fn sibling_ui_exe_matches_platform_binary_name() {
        let dir = tempfile::tempdir().unwrap();
        let cli_name = if cfg!(windows) {
            "deadbolt.exe"
        } else {
            "deadbolt"
        };
        let ui_name = if cfg!(windows) {
            "deadbolt-ui.exe"
        } else {
            "deadbolt-ui"
        };
        let cli = dir.path().join(cli_name);
        let ui = dir.path().join(ui_name);
        std::fs::write(&cli, b"").unwrap();
        // Missing sibling fails closed.
        assert!(!is_sibling_ui_exe_of(ui.to_str().unwrap(), &cli));
        std::fs::write(&ui, b"").unwrap();
        assert!(is_sibling_ui_exe_of(ui.to_str().unwrap(), &cli));
    }
}
