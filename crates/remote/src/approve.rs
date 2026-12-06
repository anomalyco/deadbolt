//! Blind, ephemeral approval mailbox. Hosts own membership checks, user
//! verification and single-consumption state. The store never authorizes a reply.
use deadbolt_core::{DeviceId, VaultId, approve::*, v2};
use zeroize::Zeroizing;

use crate::{Area, ByteRange, ObjStore, PutOutcome, RemoteError, RemotePath, path::area_prefix};

pub const MAX_REQUEST_OBJECT: usize = 20 * 1024;
pub const MAX_TTL_MS: u64 = MAX_TTL_SECS * 1000;
/// Clock-skew grace margin added on top of `MAX_TTL_MS` before mailbox GC may
/// delete an object, preventing a fast collector from deleting a live request.
pub const CLOCK_SKEW_MS: u64 = MAX_CLOCK_SKEW_SECS * 1000;
pub const DEFAULT_GC_TTL_MS: u64 = MAX_TTL_MS.saturating_add(CLOCK_SKEW_MS);
const TAG: &[u8] = b"deadbolt/v2 approve mailbox\0";

#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    #[error(transparent)]
    Remote(#[from] RemoteError),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error(transparent)]
    Crypto(#[from] v2::CryptoError),
    #[error("approval object already exists")]
    Exists,
    #[error("invalid approval object")]
    Invalid,
}

fn request_path(vault: VaultId, req_id: [u8; 16]) -> RemotePath {
    RemotePath::ApprovalRequest { vault, req_id }
}

fn aad(vault: VaultId, req_id: &[u8; 16]) -> Vec<u8> {
    [TAG, vault.as_bytes(), req_id].concat()
}

fn key(epoch: &v2::EpochKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        "deadbolt/v2 approve mailbox key",
        epoch.as_bytes(),
    ))
}

pub async fn put_request(
    store: &impl ObjStore,
    vault: VaultId,
    epoch: &v2::EpochKey,
    request: &SignedRequest,
    now_unix: u64,
) -> Result<(), MailboxError> {
    let req = request.verify(now_unix)?;
    if req.vault_hint.is_some_and(|v| v != vault) {
        return Err(MailboxError::Invalid);
    }
    let bytes = Zeroizing::new(request.encode()?);
    let padded = v2::padme_pad(&bytes)?;
    let (nonce, ct) = v2::aead_seal(&key(epoch), &aad(vault, &req.req_id), &padded)?;
    let sealed = [nonce.as_slice(), &ct].concat();
    create(store, &request_path(vault, req.req_id), &sealed).await
}

/// One `LIST` of a vault's mailbox: canonical unexpired request ids (names,
/// not trusted requests) and the object names past `DEFAULT_GC_TTL_MS`, so a
/// poll and its GC share a single list operation.
#[derive(Debug, Default)]
pub struct MailboxListing {
    pub pending: Vec<[u8; 16]>,
    pub expired: Vec<String>,
}

/// Call `get_request` and check current membership before displaying any
/// request named in `pending`; pass `expired` to `delete_expired`.
pub async fn list_mailbox(
    store: &impl ObjStore,
    vault: VaultId,
    now_unix_ms: u64,
) -> Result<MailboxListing, MailboxError> {
    let mut out = MailboxListing::default();
    for name in store
        .list(&area_prefix(&vault, Area::Approve), None)
        .await?
    {
        let (req_id, is_request) = match RemotePath::parse(&name) {
            Ok(RemotePath::ApprovalRequest { vault: v, req_id }) if v == vault => (req_id, true),
            Ok(RemotePath::ApprovalResponse {
                vault: v, req_id, ..
            }) if v == vault => (req_id, false),
            _ => continue,
        };
        let req_ms = request_unix_ms(&req_id);
        let age = now_unix_ms.saturating_sub(req_ms);
        if age > DEFAULT_GC_TTL_MS {
            out.expired.push(name);
        } else if is_request
            && req_ms <= now_unix_ms.saturating_add(CLOCK_SKEW_MS)
            && age < DEFAULT_GC_TTL_MS
        {
            out.pending.push(req_id);
        }
    }
    Ok(out)
}

/// Returns canonical, unexpired request ids. See `list_mailbox`.
pub async fn list_pending_requests(
    store: &impl ObjStore,
    vault: VaultId,
    now_unix_ms: u64,
) -> Result<Vec<[u8; 16]>, MailboxError> {
    Ok(list_mailbox(store, vault, now_unix_ms).await?.pending)
}

/// Deletes names `list_mailbox` reported expired.
pub async fn delete_expired(store: &impl ObjStore, expired: Vec<String>) -> CleanupReport {
    delete_all(store, expired).await
}

pub async fn get_request(
    store: &impl ObjStore,
    vault: VaultId,
    epoch: &v2::EpochKey,
    req_id: [u8; 16],
    now_unix: u64,
) -> Result<Option<SignedRequest>, MailboxError> {
    let Some(bytes) = store
        .get(
            &request_path(vault, req_id).to_name(),
            Some(ByteRange::new(0, MAX_REQUEST_OBJECT as u64)),
        )
        .await?
    else {
        return Ok(None);
    };
    if bytes.len() < 40 || bytes.len() > MAX_REQUEST_OBJECT {
        return Err(MailboxError::Invalid);
    }
    let nonce = bytes[..24].try_into().map_err(|_| MailboxError::Invalid)?;
    let padded = v2::aead_open(&key(epoch), nonce, &aad(vault, &req_id), &bytes[24..])?;
    let request = SignedRequest::decode(v2::padme_unpad(&padded)?, now_unix)?;
    if request.request.req_id != req_id || request.request.vault_hint.is_some_and(|v| v != vault) {
        return Err(MailboxError::Invalid);
    }
    Ok(Some(request))
}

pub async fn put_response(
    store: &impl ObjStore,
    vault: VaultId,
    request: &ApprovalRequest,
    response: &SignedResponse,
    now_unix: u64,
) -> Result<(), MailboxError> {
    response.verify(request, now_unix)?;
    if request.vault_hint.is_some_and(|v| v != vault) {
        return Err(MailboxError::Invalid);
    }
    let path = RemotePath::ApprovalResponse {
        vault,
        req_id: request.req_id,
        approver: response.response.approver_device,
    };
    create(store, &path, &response.encode()?).await
}

pub async fn list_responses(
    store: &impl ObjStore,
    vault: VaultId,
    req_id: [u8; 16],
) -> Result<Vec<DeviceId>, MailboxError> {
    let prefix = format!(
        "{}{}.r.",
        area_prefix(&vault, Area::Approve),
        deadbolt_core::hex(&req_id)
    );
    Ok(store
        .list(&prefix, None)
        .await?
        .iter()
        .filter_map(|name| match RemotePath::parse(name).ok()? {
            RemotePath::ApprovalResponse {
                vault: v,
                req_id: id,
                approver,
            } if v == vault && id == req_id => Some(approver),
            _ => None,
        })
        .collect())
}

/// Verification is request-bound; the caller still checks active membership
/// before decrypting the grants or consuming a first valid answer.
pub async fn get_response(
    store: &impl ObjStore,
    vault: VaultId,
    request: &ApprovalRequest,
    approver: DeviceId,
    now_unix: u64,
) -> Result<Option<SignedResponse>, MailboxError> {
    if request.vault_hint.is_some_and(|v| v != vault) {
        return Err(MailboxError::Invalid);
    }
    let name = RemotePath::ApprovalResponse {
        vault,
        req_id: request.req_id,
        approver,
    }
    .to_name();
    let Some(bytes) = store
        .get(&name, Some(ByteRange::new(0, MAX_RESPONSE_BYTES as u64)))
        .await?
    else {
        return Ok(None);
    };
    let response = SignedResponse::decode(&bytes)?;
    response.verify(request, now_unix)?;
    if response.response.approver_device != approver {
        return Err(MailboxError::Invalid);
    }
    Ok(Some(response))
}

/// Best-effort deletion reports failures so the host can retry or leave them to
/// the next GC. Deletion is housekeeping, never evidence of authorization.
#[derive(Debug, Default)]
pub struct CleanupReport {
    pub deleted: usize,
    pub failed: Vec<(String, RemoteError)>,
}

pub async fn cleanup_request(
    store: &impl ObjStore,
    vault: VaultId,
    req_id: [u8; 16],
) -> Result<CleanupReport, MailboxError> {
    let prefix = format!(
        "{}{}.",
        area_prefix(&vault, Area::Approve),
        deadbolt_core::hex(&req_id)
    );
    let mut names = store.list(&prefix, None).await?;
    names.retain(|n| {
        matches!(
            RemotePath::parse(n),
            Ok(RemotePath::ApprovalRequest {
                vault: v,
                req_id: id
            } | RemotePath::ApprovalResponse {
                vault: v,
                req_id: id,
                ..
            }) if v == vault && id == req_id
        )
    });
    Ok(delete_all(store, names).await)
}

pub async fn gc_expired(
    store: &impl ObjStore,
    vault: VaultId,
    now_unix_ms: u64,
    ttl_ms: u64,
) -> Result<CleanupReport, MailboxError> {
    // Never let a configuration mistake remove a still-valid request.
    if ttl_ms < DEFAULT_GC_TTL_MS {
        return Err(MailboxError::Invalid);
    }
    let names = store
        .list(&area_prefix(&vault, Area::Approve), None)
        .await?;
    let expired = names
        .into_iter()
        .filter(|name| match RemotePath::parse(name) {
            Ok(
                RemotePath::ApprovalRequest { vault: v, req_id }
                | RemotePath::ApprovalResponse {
                    vault: v, req_id, ..
                },
            ) if v == vault => now_unix_ms.saturating_sub(request_unix_ms(&req_id)) > ttl_ms,
            _ => false,
        })
        .collect();
    Ok(delete_all(store, expired).await)
}

async fn create(
    store: &impl ObjStore,
    path: &RemotePath,
    bytes: &[u8],
) -> Result<(), MailboxError> {
    match store.put(&path.to_name(), bytes, true).await? {
        PutOutcome::Created => Ok(()),
        PutOutcome::AlreadyExists => Err(MailboxError::Exists),
    }
}

async fn delete_all(store: &impl ObjStore, names: Vec<String>) -> CleanupReport {
    let mut report = CleanupReport::default();
    for name in names {
        match store.delete(&name).await {
            Ok(()) => report.deleted += 1,
            Err(error) => report.failed.push((name, error)),
        }
    }
    report
}

#[cfg(test)]
mod tests;
