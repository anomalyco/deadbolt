//! Cross-device agent approval inbox (`poll_pending_approvals` & `decide_approval`)
//! built directly on `deadbolt_core::approve` and `deadbolt_remote::approve`,
//! structured so HTTP I/O NEVER holds `MobileSession`'s mutex.

mod candidates;
pub(crate) mod decide;
pub(crate) mod p2p;
mod push;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use tokio::task::JoinSet;

use self::candidates::{
    non_empty_title, rank_fuzzy_in_shared, resolve_exact_specs, secret_for_field,
    shared_vaults_for, shared_vaults_for_p2p,
};
use deadbolt_core::approve::{
    ApprovalRequest, ApprovedGrant, AskTargetSpec, DecisionPayload, SignedRequest,
    mailbox_epoch_key, parse_destinations, sanitize_untrusted_text,
};
use deadbolt_core::{ItemId, Vault, VaultId};
use deadbolt_engine::Engine;
use deadbolt_remote::approve as mailbox;

use crate::remote::{RemoteBackend, load_saved};
use crate::session::{MobileSession, POLL_PASS_BUDGET, resolve_now};
use crate::types::{
    MobileApprovalCandidate, MobileApprovalChoice, MobileError, MobilePendingApproval, Result,
};

pub(crate) const MAX_CACHED_APPROVALS: usize = 256;
pub(crate) const MAX_INVALIDATED_APPROVALS: usize = 4096;
const POLL_GC_THROTTLE_SECS: u64 = 60;
const DEFAULT_VAULT_POLL_TIMEOUT: Duration = Duration::from_secs(8);

pub(crate) type ApprovalCacheKey = (VaultId, [u8; 16]);

/// Where a cached request came from. `Both` means a mailbox poll and a live
/// `deadbolt/approve/1` message carried the same signed request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ApprovalSource {
    Mailbox,
    P2p { origin_net: [u8; 32] },
    Both { origin_net: [u8; 32] },
}

impl ApprovalSource {
    pub(crate) fn via_p2p(&self) -> bool {
        !matches!(self, Self::Mailbox)
    }

    pub(crate) fn origin_net(&self) -> Option<[u8; 32]> {
        match self {
            Self::Mailbox => None,
            Self::P2p { origin_net } | Self::Both { origin_net } => Some(*origin_net),
        }
    }
}

#[derive(Clone)]
pub(crate) struct CachedApproval {
    pub vault: VaultId,
    pub signed: SignedRequest,
    pub expected_exact: Option<Vec<(VaultId, ItemId, String)>>,
    pub exact_items: Vec<MobileApprovalCandidate>,
    pub offered_candidates: Vec<MobileApprovalCandidate>,
    pub poisoned: bool,
    pub source: ApprovalSource,
}

/// Session-scoped approval snapshot, irreversible invalidation ledger, and per-vault GC throttle.
pub(crate) struct ApprovalState {
    pub snapshots: BTreeMap<ApprovalCacheKey, CachedApproval>,
    pub invalidated: HashMap<ApprovalCacheKey, u64>,
    pub last_gc_unix: HashMap<VaultId, u64>,
    pub max_snapshots: usize,
    pub max_invalidated: usize,
}

impl Default for ApprovalState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalState {
    pub(crate) fn new() -> Self {
        Self {
            snapshots: BTreeMap::new(),
            invalidated: HashMap::new(),
            last_gc_unix: HashMap::new(),
            max_snapshots: MAX_CACHED_APPROVALS,
            max_invalidated: MAX_INVALIDATED_APPROVALS,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.snapshots.clear();
        self.invalidated.clear();
        self.last_gc_unix.clear();
    }

    pub(crate) fn prune(&mut self, now_unix: u64) {
        self.snapshots
            .retain(|_, c| c.signed.request.expires_unix > now_unix);
        self.invalidated.retain(|_, exp| *exp > now_unix);
    }

    pub(crate) fn mark_invalidated(&mut self, key: ApprovalCacheKey, expires_unix: u64) {
        if let Some(existing_exp) = self.invalidated.get_mut(&key) {
            *existing_exp = (*existing_exp).max(expires_unix);
            self.snapshots.remove(&key);
            return;
        }
        if self.invalidated.len() < self.max_invalidated {
            self.snapshots.remove(&key);
            self.invalidated.insert(key, expires_unix);
        } else if let Some(c) = self.snapshots.get_mut(&key) {
            c.poisoned = true;
        }
    }
}

fn open_vault_mailboxes(
    engine: &Engine,
) -> Vec<(VaultId, deadbolt_core::v2::EpochKey, RemoteBackend)> {
    let mut out = Vec::new();
    for (&vid, vault) in &engine.vaults {
        if vault.is_member(&engine.id)
            && let Some(ek) = mailbox_epoch_key(vault)
            && let Ok(Some(saved)) = load_saved(engine.store(), &vid)
            && let Ok(rem) = RemoteBackend::open(&saved.remote)
        {
            out.push((vid, ek, rem));
        }
    }
    out
}

fn verify_member_entry<'a>(
    engine: &Engine,
    state: &mut ApprovalState,
    cache_key: Option<ApprovalCacheKey>,
    entry: &'a CachedApproval,
    now_unix: u64,
) -> Result<(&'a ApprovalRequest, Vec<VaultId>)> {
    let req = entry.signed.verify(now_unix).map_err(|e| match e {
        deadbolt_core::approve::ApprovalError::Expired => MobileError::Expired {
            message: "approval request has expired".into(),
        },
        other => MobileError::Forbidden {
            message: other.to_string(),
        },
    })?;
    if req.origin_device == engine.id {
        return Err(MobileError::Forbidden {
            message: "a device cannot approve its own request".into(),
        });
    }
    let mut shared = match entry.source {
        ApprovalSource::Mailbox => shared_vaults_for(engine, req, entry.vault),
        ApprovalSource::P2p { .. } | ApprovalSource::Both { .. } => {
            shared_vaults_for_p2p(engine, req)
        }
    };
    // A `Both` snapshot is tied to the mailbox vault it was first seen in: if
    // that vault no longer admits both devices, the snapshot is stale.
    if entry.source.via_p2p()
        && !shared.contains(&entry.vault)
        && !matches!(entry.source, ApprovalSource::P2p { .. })
    {
        shared.clear();
    }
    if shared.is_empty() {
        if let Some(k) = cache_key {
            state.mark_invalidated(k, entry.signed.request.expires_unix);
        }
        return Err(MobileError::Forbidden {
            message: "requesting device is no longer an active vault member".into(),
        });
    }
    Ok((req, shared))
}

fn ingest_polled_request(
    engine: &Engine,
    state: &mut ApprovalState,
    vault: &Vault,
    req_id: [u8; 16],
    signed: SignedRequest,
    responded: bool,
    now: u64,
) -> Option<MobilePendingApproval> {
    let me = engine.id;
    let vid = vault.id();
    let key = (vid, req_id);
    if state.invalidated.contains_key(&key) {
        return None;
    }
    let req = signed.verify(now).ok()?;
    if req.origin_device == me {
        return None;
    }
    let shared = shared_vaults_for(engine, req, vid);
    if shared.is_empty() {
        return None;
    }
    if responded {
        state.mark_invalidated(key, req.expires_unix);
        return None;
    }
    let is_fuzzy = req
        .specs
        .iter()
        .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }));
    let (live_exact, live_shown, live_cands) =
        resolve_live(engine, state, key, &shared, req, is_fuzzy)?;

    let drifted = state.snapshots.get(&key).is_some_and(|ex| {
        ex.signed != signed
            || ex.expected_exact != live_exact
            || (!is_fuzzy && ex.exact_items != live_shown)
            || (is_fuzzy && ex.offered_candidates != live_cands)
            || ex.poisoned
    });
    if drifted {
        if let Some(ex) = state.snapshots.get(&key) {
            let expires = ex.signed.request.expires_unix.max(req.expires_unix);
            state.mark_invalidated(key, expires);
        }
        return None;
    }
    if let Some(ex) = state.snapshots.get_mut(&key) {
        // The same signed request also arrived live: settle over both paths.
        if let ApprovalSource::P2p { origin_net } = ex.source {
            ex.source = ApprovalSource::Both { origin_net };
        }
    } else {
        cache_new(
            state,
            key,
            CachedApproval {
                vault: vid,
                signed: signed.clone(),
                expected_exact: live_exact,
                exact_items: live_shown,
                offered_candidates: live_cands,
                poisoned: false,
                source: ApprovalSource::Mailbox,
            },
        )?;
    }
    let entry = state.snapshots.get(&key)?;
    pending_item(engine, vault, req, entry)
}

/// Resolves a request's live exact targets or fuzzy candidates. A failed or
/// empty resolution invalidates any cached snapshot of it.
type LiveResolution = (
    Option<Vec<(VaultId, ItemId, String)>>,
    Vec<MobileApprovalCandidate>,
    Vec<MobileApprovalCandidate>,
);

fn resolve_live(
    engine: &Engine,
    state: &mut ApprovalState,
    key: ApprovalCacheKey,
    shared: &[VaultId],
    req: &ApprovalRequest,
    is_fuzzy: bool,
) -> Option<LiveResolution> {
    let inv_existing = |st: &mut ApprovalState| {
        if let Some(ex) = st.snapshots.get(&key) {
            st.mark_invalidated(key, ex.signed.request.expires_unix.max(req.expires_unix));
        }
    };
    if is_fuzzy {
        if req.specs.len() != 1 {
            return None;
        }
        let Ok(cands) = rank_fuzzy_in_shared(engine, shared, &req.specs[0]) else {
            inv_existing(state);
            return None;
        };
        if cands.is_empty() {
            inv_existing(state);
            return None;
        }
        Some((None, Vec::new(), cands))
    } else {
        let Ok(exact) = resolve_exact_specs(engine, shared, &req.specs) else {
            inv_existing(state);
            return None;
        };
        Some((Some(exact.pairs), exact.shown, Vec::new()))
    }
}

fn cache_new(
    state: &mut ApprovalState,
    key: ApprovalCacheKey,
    entry: CachedApproval,
) -> Option<()> {
    if state.snapshots.len() >= state.max_snapshots {
        if state.invalidated.len() >= state.max_invalidated {
            return None;
        }
        let (&oldest_key, oldest_val) = state.snapshots.iter().next()?;
        let oldest_exp = oldest_val.signed.request.expires_unix;
        state.snapshots.remove(&oldest_key);
        state.invalidated.insert(oldest_key, oldest_exp);
    }
    state.snapshots.insert(key, entry);
    Some(())
}

/// The user-facing snapshot of one cached request.
fn pending_item(
    engine: &Engine,
    vault: &Vault,
    req: &ApprovalRequest,
    entry: &CachedApproval,
) -> Option<MobilePendingApproval> {
    let dests = parse_destinations(&req.destination).ok()?;
    let canonical_dest = dests
        .iter()
        .map(|d| d.canonical.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let is_fuzzy = req
        .specs
        .iter()
        .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }));
    let raw_origin = engine
        .device_info(&req.origin_device, &Default::default())
        .name
        .unwrap_or_else(|| req.origin_device.to_string()[..8].to_string());
    let origin_name = sanitize_untrusted_text(&raw_origin, 48);
    Some(MobilePendingApproval {
        req_id: deadbolt_core::hex(&req.req_id),
        vault_id: vault.id().to_string(),
        vault_name: sanitize_untrusted_text(vault.name(), 80),
        origin_device_id: req.origin_device.to_string(),
        origin_device_name: if origin_name.is_empty() {
            req.origin_device.to_string()[..8].to_string()
        } else {
            origin_name
        },
        caller: sanitize_untrusted_text(&req.caller, 64),
        destination: sanitize_untrusted_text(&canonical_dest, 160),
        carried: sanitize_untrusted_text(&req.carried, 64),
        command: sanitize_untrusted_text(&req.command, 160),
        purpose: sanitize_untrusted_text(&req.purpose, 240),
        is_fuzzy,
        candidates: entry.offered_candidates.clone(),
        exact_items: entry.exact_items.clone(),
        issued_unix: req.issued_unix,
        expires_unix: req.expires_unix,
        via_p2p: entry.source.via_p2p(),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal locked allow-payload builder"
)]
fn build_allow_payload(
    engine: &Engine,
    state: &mut ApprovalState,
    cache_key: Option<ApprovalCacheKey>,
    entry: &CachedApproval,
    req: &ApprovalRequest,
    shared: &[VaultId],
    allow_session: bool,
    chosen: &[MobileApprovalChoice],
) -> Result<DecisionPayload> {
    let entry_exp = entry.signed.request.expires_unix;
    let inv_err = |st: &mut ApprovalState, err: MobileError| -> MobileError {
        if let Some(k) = cache_key {
            st.mark_invalidated(k, entry_exp);
        }
        err
    };
    if req
        .specs
        .iter()
        .all(|sp| matches!(sp, AskTargetSpec::Fuzzy { .. }))
    {
        let [choice] = chosen else {
            return Err(MobileError::InvalidInput {
                message: "fuzzy approval requires selecting one candidate".into(),
            });
        };
        if !entry.offered_candidates.iter().any(|c| {
            c.vault_id == choice.vault_id && c.item_id == choice.item_id && c.field == choice.field
        }) {
            return Err(MobileError::Forbidden {
                message: "selected credential was not among the offered candidates".into(),
            });
        }
        let vid = VaultId::from_hex(&choice.vault_id).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid candidate vault id".into(),
        })?;
        if !shared.contains(&vid) {
            return Err(MobileError::Forbidden {
                message: "selected vault is not shared with origin device".into(),
            });
        }
        let iid = ItemId::from_hex(&choice.item_id).ok_or_else(|| MobileError::InvalidInput {
            message: "invalid candidate item id".into(),
        })?;
        let Some(item) = engine
            .vault(&vid)
            .item_without_files(&iid)
            .filter(|i| !i.deleted)
        else {
            return Err(inv_err(
                state,
                MobileError::NotFound {
                    message: "selected item is no longer available".into(),
                },
            ));
        };
        let secret = secret_for_field(&item, &choice.field).map_err(|e| inv_err(state, e))?;
        Ok(DecisionPayload::Allow {
            lease: allow_session,
            grants: vec![ApprovedGrant {
                vault: vid,
                item: iid,
                field: choice.field.clone(),
                title: non_empty_title(&deadbolt_core::listing::label(&item), 256),
                secret,
            }],
        })
    } else {
        let Some(expected) = &entry.expected_exact else {
            return Err(inv_err(
                state,
                MobileError::Conflict {
                    message: "missing exact approval snapshot; ask again".into(),
                },
            ));
        };
        let exact =
            resolve_exact_specs(engine, shared, &req.specs).map_err(|e| inv_err(state, e))?;
        if expected != &exact.pairs {
            return Err(inv_err(
                state,
                MobileError::Conflict {
                    message: "credential changed while awaiting approval; ask again".into(),
                },
            ));
        }
        Ok(DecisionPayload::Allow {
            lease: allow_session,
            grants: exact.grants,
        })
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn poll_pending_approvals(&self, now_unix: u64) -> Result<Vec<MobilePendingApproval>> {
        self.poll_pending_approvals_with_timeout(now_unix, DEFAULT_VAULT_POLL_TIMEOUT)
    }
}

impl MobileSession {
    pub(crate) fn poll_pending_approvals_with_timeout(
        &self,
        now_unix: u64,
        per_vault_budget: Duration,
    ) -> Result<Vec<MobilePendingApproval>> {
        let now = resolve_now(now_unix);
        let (g, me, targets) = {
            let (mut s, g) = self.lock_gen()?;
            s.approvals.prune(now);
            let me = s.engine.id;
            let targets: Vec<_> = open_vault_mailboxes(&s.engine)
                .into_iter()
                .map(|(vid, epoch_key, remote)| {
                    let due_gc = s
                        .approvals
                        .last_gc_unix
                        .get(&vid)
                        .is_none_or(|&last| now.saturating_sub(last) >= POLL_GC_THROTTLE_SECS);
                    if due_gc {
                        // Reserve GC slot upfront before releasing the mutex so concurrent
                        // polls cannot both observe `due_gc == true` for the same vault.
                        s.approvals.last_gc_unix.insert(vid, now);
                    }
                    let inv: HashSet<[u8; 16]> = s
                        .approvals
                        .invalidated
                        .keys()
                        .filter_map(|&(v, id)| (v == vid).then_some(id))
                        .collect();
                    (vid, epoch_key, remote, due_gc, inv)
                })
                .collect();
            (g, me, targets)
        };

        let target_count = targets.len();
        let fetched = self.run_net(g, POLL_PASS_BUDGET, async move {
            let now_ms = now.saturating_mul(1000);
            let mut set = JoinSet::new();
            for (vid, epoch_key, remote, due_gc, inv) in targets {
                set.spawn(async move {
                    let res: std::result::Result<(VaultId, Vec<_>), String> =
                        match tokio::time::timeout(per_vault_budget, async move {
                            // 1 full-prefix LIST on `<vault>/a/` per vault (plus `<req_id>.r.`
                            // response LISTs only when live pending requests exist).
                            let listing = mailbox::list_mailbox(&remote, vid, now_ms)
                                .await
                                .map_err(|e| format!("{e:#}"))?;
                            if due_gc && !listing.expired.is_empty() {
                                drop(mailbox::delete_expired(&remote, listing.expired).await);
                            }
                            let mut reqs = Vec::new();
                            for req_id in listing.pending.into_iter().take(16) {
                                if inv.contains(&req_id) {
                                    continue;
                                }
                                let Ok(Some(signed)) =
                                    mailbox::get_request(&remote, vid, &epoch_key, req_id, now)
                                        .await
                                else {
                                    continue;
                                };
                                if signed.verify(now).is_ok_and(|r| r.origin_device != me) {
                                    let responded = mailbox::list_responses(&remote, vid, req_id)
                                        .await
                                        .is_ok_and(|r| r.contains(&me));
                                    reqs.push((req_id, signed, responded));
                                }
                            }
                            Ok((vid, reqs))
                        })
                        .await
                        {
                            Ok(inner) => inner,
                            Err(_) => Err("approval mailbox poll timed out".into()),
                        };
                    (vid, res)
                });
            }
            let mut out = Vec::new();
            let mut errors: Vec<(VaultId, String)> = Vec::new();
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((_, Ok(res))) => out.push(res),
                    Ok((vid, Err(err))) => errors.push((vid, err)),
                    Err(join_err) => {
                        errors.push((VaultId::from_bytes([0; 32]), join_err.to_string()));
                    }
                }
            }
            if target_count > 0 && out.is_empty() {
                errors.sort_by_key(|(vid, _)| *vid);
                let message = errors
                    .into_iter()
                    .next()
                    .map(|(_, msg)| msg)
                    .unwrap_or_else(|| "approval mailbox poll failed".into());
                return Err(MobileError::Network { message });
            }
            out.sort_by_key(|(vid, _)| *vid);
            Ok(out)
        })?;

        let mut s = self.commit_gen(g)?;
        let s = &mut *s;
        s.approvals.prune(now);
        let mut pending = Vec::new();
        let mut seen = HashSet::new();
        for (vid, reqs) in fetched {
            let Some(vault) = s.engine.held(&vid).filter(|v| v.is_member(&me)) else {
                continue;
            };
            for (req_id, signed, responded) in reqs {
                if let Some(item) = ingest_polled_request(
                    &s.engine,
                    &mut s.approvals,
                    vault,
                    req_id,
                    signed,
                    responded,
                    now,
                ) && seen.insert(item.req_id.clone())
                {
                    pending.push(item);
                }
            }
        }
        // Live `deadbolt/approve/1` requests stay visible even when no vault
        // has a mailbox configured; a request seen both ways appears once.
        for item in p2p::collect_pending(&s.engine, &mut s.approvals, now) {
            if seen.insert(item.req_id.clone()) {
                pending.push(item);
            }
        }
        pending.sort_by_key(|p| (p.issued_unix, p.req_id.clone()));
        Ok(pending)
    }
}
