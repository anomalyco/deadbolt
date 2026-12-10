//! End-to-end direct networking: four-word pairing, vault sync, and live
//! cross-device approvals over `deadbolt/pair/3`, `deadbolt/sync/1` and
//! `deadbolt/approve/1`, all in process on `NodeConfig::local_only`.

use std::path::Path;
use std::time::Duration;

use deadbolt_core::approve::{
    ApprovalRequest, AskTargetSpec, DecisionPayload, SignedWithdraw, VERSION, WithdrawReason,
    new_request_id,
};
use deadbolt_core::v2::{DeviceKeys, KemSecret};
use deadbolt_core::{DeviceId, VaultId};
use deadbolt_net::{NodeConfig, PairingOptions, Rendezvous};

use super::{field, test_session};
use crate::{
    MobileApprovalChoice, MobileError, MobileFieldInput, MobilePendingApproval, MobileSession,
};

const PAIR_OPTIONS: PairingOptions = PairingOptions {
    ttl: Duration::from_secs(120),
    find_timeout: Duration::from_secs(30),
};

fn net_key(session: &MobileSession) -> [u8; 32] {
    let guard = session.state.inner.lock().unwrap();
    *guard.as_ref().unwrap().engine.keys().net_key().to_bytes()
}

fn start_network(session: &MobileSession, rendezvous: &Path) {
    let mut config = NodeConfig::local_only(net_key(session));
    config.rendezvous = Rendezvous::Dir(rendezvous.to_path_buf());
    session.start_network_with_config(config).unwrap();
}

#[tokio::test]
async fn stopping_an_inflight_start_keeps_the_node_down_until_restarted() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let config = || NodeConfig::local_only(net_key(&session));
    let state = &session.state;
    let gate = state.net_start.lock().await;
    let mut start = std::pin::pin!(state.ensure_network());
    tokio::select! {
        biased;
        result = &mut start => panic!("node start unexpectedly passed the start mutex: {result:?}"),
        () = std::future::ready(()) => {}
    }
    session.stop_network();
    drop(gate);
    assert!(matches!(start.await, Err(MobileError::Network { .. })));
    assert!(!session.network_status().unwrap().running);
    assert!(session.start_network_with_config(config()).unwrap().running);
}

fn secret_field(name: &str, value: &str) -> MobileFieldInput {
    MobileFieldInput {
        name: name.into(),
        value: value.into(),
        kind: Some("secret".into()),
    }
}

fn wait_until<T>(mut check: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..400 {
        if let Some(value) = check() {
            return Some(value);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

fn pending_with(session: &MobileSession, now: u64, req_id: &str) -> Option<MobilePendingApproval> {
    session
        .pending_approvals(now)
        .ok()?
        .into_iter()
        .find(|pending| pending.req_id == req_id)
}

fn request(
    origin: DeviceId,
    vault: VaultId,
    item: &str,
    req_kem_pk: [u8; 32],
    issued: u64,
    ttl: u64,
) -> ApprovalRequest {
    ApprovalRequest {
        version: VERSION,
        req_id: new_request_id(issued * 1000).unwrap(),
        vault_hint: Some(vault),
        specs: vec![AskTargetSpec::Exact {
            vault: None,
            item: item.into(),
            field: "password".into(),
        }],
        destination: "https://example.com/api".into(),
        carried: "Authorization: Bearer".into(),
        command: "curl https://example.com/api".into(),
        caller: "opencode".into(),
        purpose: "run the nightly task".into(),
        origin_device: origin,
        req_kem_pk,
        issued_unix: issued,
        expires_unix: issued + ttl,
    }
}

#[test]
fn iroh_pair_sync_and_p2p_approvals_work_end_to_end() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha Mac");
    let b = test_session(b_dir.path(), "Beta iPhone");
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());

    let vault = a.create_vault("work".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let vault_key = VaultId::from_hex(&vault_id).unwrap();
    a.create_item(
        Some(vault_id.clone()),
        "login".into(),
        Some("Shared Login".into()),
        vec![
            field("username", "sam@example.com"),
            secret_field("password", "shared-secret-123"),
            field("url", "https://example.com"),
        ],
        false,
        Vec::new(),
    )
    .unwrap();

    // --- Four-word pairing: A shows the code, B enters it ---
    let handle = a
        .start_iroh_add_with_options(Some("work".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    assert_eq!(code.split('-').count(), 4, "{code}");
    assert!(handle.expires_unix() > 0);
    let b_device = b.device_id().unwrap();
    let b_for_thread = b.clone();
    let join_thread =
        std::thread::spawn(move || b_for_thread.join_iroh_with_options(code, PAIR_OPTIONS));
    let added = handle.wait_for_device().unwrap();
    let joined = join_thread.join().unwrap().unwrap();
    assert_eq!(added.id, b_device);
    assert_eq!(added.name.as_deref(), Some("Beta iPhone"));
    assert_eq!(joined.id, vault_id);
    assert!(joined.is_member);

    let b_items = b
        .list_items(
            Some(vault_id.clone()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert!(
        b_items.iter().any(|item| item.label == "Shared Login"),
        "{b_items:?}"
    );

    // --- P2P sync: B writes, A dials and receives ---
    b.create_item(
        Some(vault_id.clone()),
        "login".into(),
        Some("Beta New Login".into()),
        vec![
            field("username", "beta@example.com"),
            secret_field("password", "beta-secret-456"),
            field("url", "https://beta.example.com"),
        ],
        false,
        Vec::new(),
    )
    .unwrap();
    let report = a.sync_peers().unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device_id == b_device && peer.error.is_none()),
        "{report:?}"
    );
    let a_items = a
        .list_items(
            Some(vault_id.clone()),
            vec!["Beta New".into()],
            None,
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert_eq!(a_items.len(), 1, "{a_items:?}");

    // --- P2P approval: A asks, B verifies and approves behind "Face ID" ---
    // The inbox verifies against the wall clock, as production does.
    let t = crate::session::resolve_now(0);
    let a_device = a.device_id().unwrap();
    let a_id = DeviceId::from_hex(&a_device).unwrap();
    let a_keys: DeviceKeys = {
        let guard = a.state.inner.lock().unwrap();
        guard.as_ref().unwrap().engine.keys()
    };
    let req_kem = KemSecret::from_bytes(&[0x91; 32]);
    let ask = request(
        a_id,
        vault_key,
        "Shared Login",
        *req_kem.public_key().as_bytes(),
        t + 1,
        90,
    );
    let ask_id = deadbolt_core::hex(&ask.req_id);
    let signed = ask.clone().sign(a_keys.sign_key()).unwrap();
    a.send_p2p_approval_request(&b_device, &signed, None)
        .unwrap();

    let pending = wait_until(|| pending_with(&b, t + 2, &ask_id))
        .expect("B receives the live approval request");
    assert!(pending.via_p2p);
    assert_eq!(pending.vault_id, vault_id);

    assert_eq!(
        b.decide_approval(
            ask_id.clone(),
            true,
            false,
            Vec::<MobileApprovalChoice>::new(),
            false,
            t + 3,
        )
        .unwrap_err(),
        MobileError::VerificationRequired
    );

    b.decide_approval(
        ask_id.clone(),
        true,
        false,
        Vec::<MobileApprovalChoice>::new(),
        true,
        t + 4,
    )
    .unwrap();

    // A receives the sealed response and opens the grant with its request KEM key.
    let req_hash = ask.request_hash();
    let response = wait_until(|| {
        a.state
            .approval_responses
            .lock()
            .unwrap()
            .get(&req_hash)
            .cloned()
    })
    .expect("A receives B's signed response over iroh");
    let decision = response.open(&ask, &req_kem, t + 5).unwrap();
    let DecisionPayload::Allow { grants, .. } = decision else {
        panic!("expected an allow decision");
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].field, "password");
    assert_eq!(grants[0].secret.as_str(), "shared-secret-123");

    // Single consumption: the second decision for the same id is refused.
    assert!(matches!(
        b.decide_approval(
            ask_id.clone(),
            true,
            false,
            Vec::<MobileApprovalChoice>::new(),
            true,
            t + 6,
        ),
        Err(MobileError::Conflict { .. })
    ));

    // --- Withdraw: A cancels a second request, B drops and refuses it ---
    let req_kem2 = KemSecret::from_bytes(&[0x92; 32]);
    let withdraw_req = request(
        a_id,
        vault_key,
        "Shared Login",
        *req_kem2.public_key().as_bytes(),
        t + 7,
        90,
    );
    let withdraw_id = deadbolt_core::hex(&withdraw_req.req_id);
    let signed_withdraw_req = withdraw_req.clone().sign(a_keys.sign_key()).unwrap();
    a.send_p2p_approval_request(&b_device, &signed_withdraw_req, None)
        .unwrap();
    wait_until(|| pending_with(&b, t + 8, &withdraw_id)).expect("B receives the second request");
    let withdraw =
        SignedWithdraw::sign(&withdraw_req, WithdrawReason::Cancelled, a_keys.sign_key()).unwrap();
    a.send_p2p_approval_withdraw(&b_device, &withdraw).unwrap();
    wait_until(|| {
        pending_with(&b, t + 9, &withdraw_id)
            .is_none()
            .then_some(())
    })
    .expect("the withdrawal removes the pending request");
    assert!(
        b.decide_approval(
            withdraw_id.clone(),
            false,
            false,
            Vec::<MobileApprovalChoice>::new(),
            false,
            t + 10,
        )
        .is_err()
    );

    // --- Spoofed transport key: not the origin device's D_net ---
    let req_kem3 = KemSecret::from_bytes(&[0x93; 32]);
    let spoofed_req = request(
        a_id,
        vault_key,
        "Shared Login",
        *req_kem3.public_key().as_bytes(),
        t + 11,
        90,
    );
    let spoofed = spoofed_req.sign(a_keys.sign_key()).unwrap();
    assert!(matches!(
        b.ingest_p2p_approval_request([0xee; 32], spoofed, t + 12),
        Err(MobileError::Forbidden { .. })
    ));

    a.stop_network();
    b.stop_network();
}
