use super::*;
use crate::MemObjStore;
use deadbolt_core::{DeviceSecret, approve::new_request_id};

fn request(at: u64) -> (SignedRequest, v2::KemSecret) {
    let signer = DeviceSecret::from_bytes(&[1; 32]);
    let kem = v2::KemSecret::from_bytes(&[2; 32]);
    (
        ApprovalRequest {
            version: 1,
            req_id: new_request_id(at * 1000).unwrap(),
            vault_hint: Some(VaultId::from_bytes([3; 32])),
            specs: vec![AskTargetSpec::Exact {
                vault: None,
                item: "Example".into(),
                field: "password".into(),
            }],
            destination: "https://example.com".into(),
            carried: "".into(),
            command: "curl".into(),
            caller: "agent".into(),
            purpose: "test".into(),
            origin_device: signer.device_id(),
            req_kem_pk: *kem.public_key().as_bytes(),
            issued_unix: at,
            expires_unix: at + 90,
        }
        .sign(&signer)
        .unwrap(),
        kem,
    )
}
#[tokio::test]
async fn mailbox_roundtrip_collision_wrong_key_and_cleanup() {
    let store = MemObjStore::new();
    let (signed, kem) = request(1000);
    let req = &signed.request;
    let vault = req.vault_hint.unwrap();
    let epoch = v2::EpochKey::from_bytes([6; 32]);
    put_request(&store, vault, &epoch, &signed, 1000)
        .await
        .unwrap();
    assert!(matches!(
        put_request(&store, vault, &epoch, &signed, 1000).await,
        Err(MailboxError::Exists)
    ));
    assert_eq!(
        list_pending_requests(&store, vault, 1001000).await.unwrap(),
        vec![req.req_id]
    );
    assert_eq!(
        get_request(&store, vault, &epoch, req.req_id, 1001)
            .await
            .unwrap()
            .unwrap()
            .request,
        *req
    );
    assert!(
        get_request(
            &store,
            vault,
            &v2::EpochKey::from_bytes([7; 32]),
            req.req_id,
            1001
        )
        .await
        .is_err()
    );
    let approver = DeviceSecret::from_bytes(&[8; 32]);
    let response = SignedResponse::seal(req, &DecisionPayload::Deny, &approver, 1001).unwrap();
    put_response(&store, vault, req, &response, 1001)
        .await
        .unwrap();
    assert_eq!(
        list_responses(&store, vault, req.req_id).await.unwrap(),
        vec![approver.device_id()]
    );
    let read = get_response(&store, vault, req, approver.device_id(), 1002)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        read.open(req, &kem, 1002).unwrap(),
        DecisionPayload::Deny
    ));
    let report = cleanup_request(&store, vault, req.req_id).await.unwrap();
    assert_eq!(report.deleted, 2);
    assert!(report.failed.is_empty());
    assert!(store.is_empty());
}
#[tokio::test]
async fn gc_only_expired_canonical_approval_objects() {
    let store = MemObjStore::new();
    let (old, _) = request(1000);
    let (new, _) = request(1300);
    let vault = old.request.vault_hint.unwrap();
    let epoch = v2::EpochKey::from_bytes([6; 32]);
    put_request(&store, vault, &epoch, &old, 1000)
        .await
        .unwrap();
    put_request(&store, vault, &epoch, &new, 1300)
        .await
        .unwrap();
    let other = RemotePath::Blob {
        vault,
        hash: [4; 32],
    }
    .to_name();
    store.plant(&other, b"keep");
    // Rejects TTL below MAX_TTL_MS + CLOCK_SKEW_MS.
    assert!(matches!(
        gc_expired(&store, vault, 2_000_000, MAX_TTL_MS).await,
        Err(MailboxError::Invalid)
    ));
    assert!(matches!(
        gc_expired(&store, vault, 2_000_000, DEFAULT_GC_TTL_MS - 1).await,
        Err(MailboxError::Invalid)
    ));
    // Slow collector (now < created_ms) and fast collector inside CLOCK_SKEW_MS grace delete nothing.
    assert_eq!(
        gc_expired(&store, vault, 500_000, DEFAULT_GC_TTL_MS)
            .await
            .unwrap()
            .deleted,
        0
    );
    assert_eq!(
        gc_expired(&store, vault, 1_301_000, DEFAULT_GC_TTL_MS)
            .await
            .unwrap()
            .deleted,
        0
    );
    assert_eq!(
        gc_expired(
            &store,
            vault,
            1_000_000_u64.saturating_add(DEFAULT_GC_TTL_MS),
            DEFAULT_GC_TTL_MS
        )
        .await
        .unwrap()
        .deleted,
        0
    );
    // One millisecond past MAX_TTL_MS + CLOCK_SKEW_MS deletes `old` only.
    let report = gc_expired(
        &store,
        vault,
        1_000_000_u64
            .saturating_add(DEFAULT_GC_TTL_MS)
            .saturating_add(1),
        DEFAULT_GC_TTL_MS,
    )
    .await
    .unwrap();
    assert_eq!(report.deleted, 1);
    assert_eq!(store.len(), 2);
    assert!(
        get_request(&store, vault, &epoch, new.request.req_id, 1331)
            .await
            .unwrap()
            .is_some()
    );
}
#[test]
fn canonical_paths() {
    let vault = VaultId::from_bytes([10; 32]);
    for path in [
        RemotePath::ApprovalRequest {
            vault,
            req_id: [11; 16],
        },
        RemotePath::ApprovalResponse {
            vault,
            req_id: [11; 16],
            approver: DeviceId::from_bytes([12; 32]),
        },
    ] {
        let name = path.to_name();
        assert_eq!(RemotePath::parse(&name).unwrap(), path);
        assert_eq!(path.area(), Area::Approve);
        assert!(name.len() <= 512);
        assert!(RemotePath::parse(&name.to_uppercase()).is_err());
        assert!(RemotePath::parse(&(name + ".q")).is_err());
    }
}

#[tokio::test]
async fn vault_hint_none_roundtrips_and_wrong_vault_hint_fails() {
    let store = MemObjStore::new();
    let (mut signed, kem) = request(2000);
    let signer = DeviceSecret::from_bytes(&[1; 32]);
    let vault = VaultId::from_bytes([3; 32]);
    let other_vault = VaultId::from_bytes([9; 32]);
    let epoch = v2::EpochKey::from_bytes([6; 32]);

    // Wrong explicit vault_hint is rejected before writing.
    assert!(
        put_request(&store, other_vault, &epoch, &signed, 2000)
            .await
            .is_err()
    );

    // vault_hint = None (fuzzy cross-vault ask) binds to the mailbox vault via AAD & K_e.
    signed.request.vault_hint = None;
    let signed = signed.request.sign(&signer).unwrap();
    put_request(&store, vault, &epoch, &signed, 2000)
        .await
        .unwrap();
    // Slight negative clock skew on reader still lists and opens the request.
    assert_eq!(
        list_pending_requests(&store, vault, 1_999_500)
            .await
            .unwrap(),
        vec![signed.request.req_id]
    );
    let fetched = get_request(&store, vault, &epoch, signed.request.req_id, 1999)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.request, signed.request);
    assert!(
        get_request(&store, other_vault, &epoch, signed.request.req_id, 2000)
            .await
            .unwrap()
            .is_none()
    );

    let approver = DeviceSecret::from_bytes(&[8; 32]);
    let resp =
        SignedResponse::seal(&fetched.request, &DecisionPayload::Deny, &approver, 2000).unwrap();
    put_response(&store, vault, &fetched.request, &resp, 2000)
        .await
        .unwrap();
    let got = get_response(&store, vault, &fetched.request, approver.device_id(), 2000)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        got.open(&fetched.request, &kem, 2000).unwrap(),
        DecisionPayload::Deny
    ));
}

#[tokio::test]
async fn one_listing_splits_pending_requests_from_expired_objects() {
    let store = MemObjStore::new();
    let (old, _) = request(1000);
    let (new, _) = request(1300);
    let vault = old.request.vault_hint.unwrap();
    let epoch = v2::EpochKey::from_bytes([6; 32]);
    put_request(&store, vault, &epoch, &old, 1000)
        .await
        .unwrap();
    put_request(&store, vault, &epoch, &new, 1300)
        .await
        .unwrap();
    let now_ms = 1_000_000 + DEFAULT_GC_TTL_MS + 1;
    let listing = list_mailbox(&store, vault, now_ms).await.unwrap();
    assert_eq!(listing.pending, vec![new.request.req_id]);
    assert_eq!(
        listing.expired,
        vec![
            RemotePath::ApprovalRequest {
                vault,
                req_id: old.request.req_id,
            }
            .to_name()
        ]
    );
    assert_eq!(delete_expired(&store, listing.expired).await.deleted, 1);
    assert_eq!(
        list_pending_requests(&store, vault, now_ms).await.unwrap(),
        vec![new.request.req_id]
    );
    assert_eq!(store.len(), 1);
}
