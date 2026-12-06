use super::*;
use crate::{NodeConfig, node::tests::Nothing};
use deadbolt_core::{DeviceSecret, VaultId, approve::*, v2};
use std::sync::atomic::{AtomicBool, Ordering};

#[tokio::test]
async fn live_request_signed_response_withdraw_and_revocation() {
    let active = Arc::new(AtomicBool::new(true));
    let member = active.clone();
    let a = Node::spawn(
        NodeConfig::local_only([1; 32]),
        Arc::new(move |_: &PeerId| member.load(Ordering::SeqCst)),
        Nothing,
    )
    .await
    .unwrap();
    let member = active.clone();
    let b = Node::spawn(
        NodeConfig::local_only([2; 32]),
        Arc::new(move |_: &PeerId| member.load(Ordering::SeqCst)),
        Nothing,
    )
    .await
    .unwrap();
    let mut ai = a.approval_inbox();
    let mut bi = b.approval_inbox();
    let origin = DeviceSecret::from_bytes(&[3; 32]);
    let approver = DeviceSecret::from_bytes(&[4; 32]);
    let kem = v2::KemSecret::from_bytes(&[5; 32]);
    let request = ApprovalRequest {
        version: 1,
        req_id: new_request_id(1_000_000).unwrap(),
        vault_hint: Some(VaultId::from_bytes([6; 32])),
        specs: vec![AskTargetSpec::Exact {
            vault: None,
            item: "Example".into(),
            field: "password".into(),
        }],
        destination: "https://example.com".into(),
        carried: "".into(),
        command: "".into(),
        caller: "agent".into(),
        purpose: "".into(),
        origin_device: origin.device_id(),
        req_kem_pk: *kem.public_key().as_bytes(),
        issued_unix: 1000,
        expires_unix: 1090,
    }
    .sign(&origin)
    .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        a.push_approval_request(b.addr(), &request).await.unwrap();
        let incoming = bi.recv().await.unwrap();
        assert_eq!(incoming.peer, a.id());
        let ApprovalMessage::Request(received) = incoming.message else {
            panic!("request");
        };
        received.verify(1001).unwrap();
        let response =
            SignedResponse::seal(&received.request, &DecisionPayload::Deny, &approver, 1001)
                .unwrap();
        b.send_approval(a.addr(), &ApprovalMessage::Response(response))
            .await
            .unwrap();
        let ApprovalMessage::Response(received) = ai.recv().await.unwrap().message else {
            panic!("response");
        };
        assert!(matches!(
            received.open(&request.request, &kem, 1002).unwrap(),
            DecisionPayload::Deny
        ));
        let withdraw =
            SignedWithdraw::sign(&request.request, WithdrawReason::Settled, &origin).unwrap();
        let results = a.broadcast_approval_withdraw(&[b.addr()], &withdraw).await;
        assert!(results[0].1.is_ok());
        let ApprovalMessage::Withdraw(received) = bi.recv().await.unwrap().message else {
            panic!("withdraw");
        };
        received.verify(&request.request).unwrap();
        // Keep a raw approval connection open to prove enforce_membership
        // tracks this ALPN, including a peer removed mid-exchange.
        let conn = a
            .inner
            .endpoint
            .connect(b.addr().to_endpoint_addr().unwrap(), APPROVE_ALPN)
            .await
            .unwrap();
        active.store(false, Ordering::SeqCst);
        assert!(a.enforce_membership() >= 1);
        conn.closed().await;
        assert!(a.push_approval_request(b.addr(), &request).await.is_err());
    })
    .await
    .unwrap();
    a.shutdown().await;
    b.shutdown().await;
}
