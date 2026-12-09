//! P2P-sourced approval requests and withdrawals (`deadbolt/approve/1`).
//!
//! The transport authenticates a `D_net` key; the signed envelope names a
//! `D_sign` device. Before a request is shown or settled, this module maps the
//! transport key to a device through a held vault's `DeviceCard` and requires
//! it to equal the envelope's origin.

use deadbolt_core::DeviceId;
use deadbolt_core::approve::{SignedRequest, SignedWithdraw};
use deadbolt_core::v2::NetPublic;
use deadbolt_engine::Engine;
use deadbolt_net::PeerId;

use super::candidates::shared_vaults_for_p2p;
use super::{
    ApprovalCacheKey, ApprovalSource, ApprovalState, CachedApproval, cache_new, pending_item,
    resolve_live, verify_member_entry,
};
use crate::session::SessionState;
use crate::types::{MobileError, MobilePendingApproval, Result};

fn approval_error(error: deadbolt_core::approve::ApprovalError) -> MobileError {
    match error {
        deadbolt_core::approve::ApprovalError::Expired => MobileError::Expired {
            message: "approval request has expired".into(),
        },
        other => MobileError::Forbidden {
            message: other.to_string(),
        },
    }
}

fn transport_device(engine: &Engine, peer: PeerId) -> Result<DeviceId> {
    engine
        .device_for_net(&NetPublic::from_bytes(peer))
        .ok_or_else(|| MobileError::Forbidden {
            message: "transport key is not a device in any held vault".into(),
        })
}

/// Verifies and caches a live request. Returns the pending snapshot, or
/// `None` when the request was already presented and settled (invalidated).
pub(crate) fn ingest_request(
    state: &SessionState,
    peer: PeerId,
    signed: SignedRequest,
    now_unix: u64,
) -> Result<Option<MobilePendingApproval>> {
    let now = crate::session::resolve_now(now_unix);
    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    let me = s.engine.id;
    let request = signed.verify(now).map_err(approval_error)?.clone();
    if request.origin_device == me {
        return Err(MobileError::Forbidden {
            message: "a device cannot approve its own request".into(),
        });
    }
    let transport = transport_device(&s.engine, peer)?;
    if transport != request.origin_device {
        return Err(MobileError::Forbidden {
            message: "transport key does not match the request's origin device".into(),
        });
    }
    if s.approvals
        .invalidated
        .keys()
        .any(|(_, id)| *id == request.req_id)
    {
        return Ok(None);
    }
    let shared = shared_vaults_for_p2p(&s.engine, &request);
    if shared.is_empty() {
        return Err(MobileError::Forbidden {
            message: "requesting device is no longer an active vault member".into(),
        });
    }
    let existing = s
        .approvals
        .snapshots
        .keys()
        .find(|(_, id)| *id == request.req_id)
        .copied();
    let primary = existing
        .map(|(vault, _)| vault)
        .or_else(|| request.vault_hint.filter(|hint| shared.contains(hint)))
        .or_else(|| shared.iter().copied().min())
        .ok_or_else(|| MobileError::Conflict {
            message: "approval request has no shared vault".into(),
        })?;
    let key = (primary, request.req_id);
    let poisoned = s
        .approvals
        .snapshots
        .get(&key)
        .is_some_and(|entry| entry.poisoned);
    if poisoned {
        if let Some(current) = s.approvals.snapshots.get(&key) {
            let expires = current
                .signed
                .request
                .expires_unix
                .max(request.expires_unix);
            s.approvals.mark_invalidated(key, expires);
        }
        return Ok(None);
    }
    if let Some(current) = s.approvals.snapshots.get(&key) {
        if current.signed != signed {
            let expires = current
                .signed
                .request
                .expires_unix
                .max(request.expires_unix);
            s.approvals.mark_invalidated(key, expires);
            return Err(MobileError::Conflict {
                message: "a different request used the same id".into(),
            });
        }
        if let ApprovalSource::P2p { origin_net } = current.source
            && origin_net != peer
        {
            return Err(MobileError::Forbidden {
                message: "request arrived from a different transport key".into(),
            });
        }
    }
    if let Some(current) = s.approvals.snapshots.get_mut(&key)
        && matches!(current.source, ApprovalSource::Mailbox)
    {
        current.source = ApprovalSource::Both { origin_net: peer };
    }
    if s.approvals.snapshots.contains_key(&key) {
        let Some(entry) = s.approvals.snapshots.get(&key) else {
            return Ok(None);
        };
        let Some(vault) = s.engine.held(&primary) else {
            return Ok(None);
        };
        return Ok(pending_item(&s.engine, vault, &request, entry));
    }

    let is_fuzzy = request
        .specs
        .iter()
        .all(|spec| matches!(spec, deadbolt_core::approve::AskTargetSpec::Fuzzy { .. }));
    let (live_exact, live_shown, live_cands) = resolve_live(
        &s.engine,
        &mut s.approvals,
        key,
        &shared,
        &request,
        is_fuzzy,
    )
    .ok_or_else(|| MobileError::NotFound {
        message: "requested item not found or ambiguous across shared vaults".into(),
    })?;
    if s.approvals.invalidated.contains_key(&key) {
        return Ok(None);
    }
    cache_new(
        &mut s.approvals,
        key,
        CachedApproval {
            vault: primary,
            signed,
            expected_exact: live_exact,
            exact_items: live_shown,
            offered_candidates: live_cands,
            poisoned: false,
            source: ApprovalSource::P2p { origin_net: peer },
        },
    )
    .ok_or_else(|| MobileError::Conflict {
        message: "too many pending approval requests".into(),
    })?;
    let Some(entry) = s.approvals.snapshots.get(&key) else {
        return Ok(None);
    };
    let Some(vault) = s.engine.held(&primary) else {
        return Ok(None);
    };
    Ok(pending_item(&s.engine, vault, &request, entry))
}

/// Verifies a withdrawal from the request's own device and invalidates the
/// cached snapshot. Returns whether a matching cached request was found.
pub(crate) fn ingest_withdraw(
    state: &SessionState,
    peer: PeerId,
    withdraw: SignedWithdraw,
    _now_unix: u64,
) -> Result<bool> {
    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    let transport = transport_device(&s.engine, peer)?;
    if transport != withdraw.withdraw.origin_device {
        return Err(MobileError::Forbidden {
            message: "transport key does not match the withdrawal's origin device".into(),
        });
    }
    let found = s
        .approvals
        .snapshots
        .iter()
        .find(|(_, entry)| entry.signed.request.request_hash() == withdraw.withdraw.req_hash)
        .map(|(key, entry)| {
            (
                *key,
                entry.signed.request.clone(),
                entry.signed.request.expires_unix,
            )
        });
    let Some((key, request, expires)) = found else {
        return Ok(false);
    };
    withdraw.verify(&request).map_err(approval_error)?;
    s.approvals.mark_invalidated(key, expires);
    Ok(true)
}

/// Every live cached snapshot, after re-checking membership and dropping any
/// request whose origin was removed from the shared vault.
pub(crate) fn collect_pending(
    engine: &Engine,
    approvals: &mut ApprovalState,
    now: u64,
) -> Vec<MobilePendingApproval> {
    let keys: Vec<ApprovalCacheKey> = approvals.snapshots.keys().copied().collect();
    let mut pending = Vec::new();
    for key in keys {
        let Some(entry) = approvals.snapshots.get(&key).cloned() else {
            continue;
        };
        let Some(vault) = engine.held(&key.0) else {
            approvals.mark_invalidated(key, entry.signed.request.expires_unix);
            continue;
        };
        let Ok((request, _shared)) = verify_member_entry(engine, approvals, Some(key), &entry, now)
        else {
            continue;
        };
        if let Some(item) = pending_item(engine, vault, request, &entry) {
            pending.push(item);
        }
    }
    pending.sort_by_key(|p| (p.issued_unix, p.req_id.clone()));
    pending
}

/// Cached approvals without any mailbox or network I/O.
pub(crate) fn pending_approvals(
    state: &SessionState,
    now_unix: u64,
) -> Result<Vec<MobilePendingApproval>> {
    let now = crate::session::resolve_now(now_unix);
    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    s.approvals.prune(now);
    Ok(collect_pending(&s.engine, &mut s.approvals, now))
}
