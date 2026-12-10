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

pub(super) const PAIR_OPTIONS: PairingOptions = PairingOptions {
    ttl: Duration::from_secs(120),
    find_timeout: Duration::from_secs(30),
};

fn net_key(session: &MobileSession) -> [u8; 32] {
    let guard = session.state.inner.lock().unwrap();
    *guard.as_ref().unwrap().engine.keys().net_key().to_bytes()
}

pub(super) fn start_network(session: &MobileSession, rendezvous: &Path) {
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

pub(super) fn wait_until<T>(mut check: impl FnMut() -> Option<T>) -> Option<T> {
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

pub(super) fn item_labels(session: &MobileSession, vault_id: &str) -> Vec<String> {
    session
        .list_items(
            Some(vault_id.to_owned()),
            Vec::new(),
            None,
            Vec::new(),
            false,
            false,
        )
        .map(|items| items.into_iter().map(|item| item.label).collect())
        .unwrap_or_default()
}

/// The direct addresses this device persisted for `device`, as the next
/// dial reads them.
fn peer_direct(session: &MobileSession, device: &str) -> Option<Vec<std::net::SocketAddr>> {
    let guard = session.state.inner.lock().unwrap();
    let s = guard.as_ref()?;
    let dev = DeviceId::from_hex(device)?;
    s.engine
        .peer(&dev)?
        .hint
        .addr
        .as_ref()
        .map(|a| a.direct.clone())
}

pub(super) fn add_item(session: &MobileSession, vault_id: &str, label: &str, secret: &str) {
    session
        .create_item(
            Some(vault_id.to_owned()),
            "login".into(),
            Some(label.into()),
            vec![
                field("username", "sam@example.com"),
                secret_field("password", secret),
            ],
            false,
            Vec::new(),
        )
        .unwrap();
}

/// The exact real-world sequence: A (the Pixel) shows a four-word code, B
/// (the iPhone) joins, then A creates an item. The joiner's manual pass must
/// deliver it, and the inviter's per-peer push must deliver the joiner's own
/// item without the joiner asking.
#[test]
fn repro_joiner_pulls_inviter_item_created_after_pairing() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Pixel 8a");
    let b = test_session(b_dir.path(), "iPhone 17e");
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());

    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let handle = a
        .start_iroh_add_with_options(Some("personal".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    let b_clone = b.clone();
    let join_thread =
        std::thread::spawn(move || b_clone.join_iroh_with_options(code, PAIR_OPTIONS));
    handle.wait_for_device().unwrap();
    join_thread.join().unwrap().unwrap();

    add_item(&a, &vault_id, "Pixel-to-iPhone-Sync", "pixel-secret-1");
    let a_id = a.device_id().unwrap();
    let report = b.sync_peers().unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device_id == a_id && peer.error.is_none()),
        "{report:?}"
    );
    assert!(
        wait_until(|| item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
            .then_some(()))
        .is_some(),
        "the joiner never listed the inviter's item"
    );

    // The other direction arrives without B calling sync_peers: B's local
    // commit makes the per-peer loop push to A.
    add_item(&b, &vault_id, "iPhone-to-Pixel-Sync", "iphone-secret-2");
    assert!(
        wait_until(|| item_labels(&a, &vault_id)
            .iter()
            .any(|label| label == "iPhone-to-Pixel-Sync")
            .then_some(()))
        .is_some(),
        "the inviter never received the joiner's item"
    );
    assert!(
        item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
    );

    a.stop_network();
    b.stop_network();
}

/// Both apps relock and unlock: each new node binds a new ephemeral port, so
/// the other side's stored address is stale. The peer that stayed up teaches
/// the restarted one its fresh `Hello` address, and a manual pass reaches the
/// other; items created before and after the restart converge both ways.
#[test]
fn repro_lock_unlock_after_pairing_then_joiner_pulls() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Pixel 8a");
    let b = test_session(b_dir.path(), "iPhone 17e");
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());

    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let handle = a
        .start_iroh_add_with_options(Some("personal".into()), PAIR_OPTIONS)
        .unwrap();
    let code = handle.code();
    let b_clone = b.clone();
    let join_thread =
        std::thread::spawn(move || b_clone.join_iroh_with_options(code, PAIR_OPTIONS));
    handle.wait_for_device().unwrap();
    join_thread.join().unwrap().unwrap();

    // The Pixel creates the item, then the auto-sync build replaces the app:
    // the session locks and unlocks into a fresh iroh node (new port).
    add_item(&a, &vault_id, "Pixel-to-iPhone-Sync", "pixel-secret-1");
    a.lock();
    let a = MobileSession::unlock_passphrase(
        a_dir.path().to_string_lossy().into_owned(),
        super::PASS.to_owned(),
    )
    .unwrap();
    start_network(&a, rendezvous.path());
    let a_id = a.device_id().unwrap();
    let a_direct = a.node_addr().unwrap().unwrap().direct_addrs;
    assert!(
        item_labels(&a, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync"),
        "the item did not survive the Pixel's relock"
    );

    // The Pixel's stored address for the iPhone is still valid, so its push
    // reaches B, delivers the pre-restart item, and its Hello teaches B the
    // Pixel's fresh ephemeral port.
    assert!(
        wait_until(|| item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
            .then_some(()))
        .is_some(),
        "the iPhone never received the pre-restart item"
    );
    assert!(
        wait_until(
            || (peer_direct(&b, &a_id).as_deref() == Some(a_direct.as_slice())).then_some(())
        )
        .is_some(),
        "the iPhone never learned the Pixel's fresh address from its Hello"
    );

    // The iPhone relocks too, then creates its own item.
    b.lock();
    let b = MobileSession::unlock_passphrase(
        b_dir.path().to_string_lossy().into_owned(),
        super::PASS.to_owned(),
    )
    .unwrap();
    start_network(&b, rendezvous.path());
    assert!(
        item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync"),
        "the item did not survive the iPhone's relock"
    );
    add_item(&b, &vault_id, "iPhone-to-Pixel-Sync", "iphone-secret-2");

    // B's record of the Pixel's address was refreshed by the inbound session
    // above, so its manual pass reaches the Pixel (whose record of B is stale
    // until this session's Hello).
    let b_id = b.device_id().unwrap();
    let b_direct = b.node_addr().unwrap().unwrap().direct_addrs;
    let report = b.sync_peers().unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device_id == a_id && peer.error.is_none()),
        "{report:?}"
    );
    assert!(
        wait_until(|| item_labels(&a, &vault_id)
            .iter()
            .any(|label| label == "iPhone-to-Pixel-Sync")
            .then_some(()))
        .is_some(),
        "the Pixel never received the post-restart item"
    );
    assert!(
        wait_until(
            || (peer_direct(&a, &b_id).as_deref() == Some(b_direct.as_slice())).then_some(())
        )
        .is_some(),
        "the Pixel never learned the iPhone's fresh address from its Hello"
    );

    a.stop_network();
    b.stop_network();
}

/// Per-peer push converges two live nodes on their own, while a third member
/// is offline: the away peer backs off alone instead of blocking the others.
#[test]
fn per_peer_push_converges_with_an_offline_member() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let c_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha");
    let b = test_session(b_dir.path(), "Beta");
    let c = test_session(c_dir.path(), "Offline");
    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let vault_key = VaultId::from_hex(&vault_id).unwrap();
    b.pair_local(&a, vault_key).unwrap();
    c.pair_local(&a, vault_key).unwrap();

    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());
    let a_id = a.device_id().unwrap();
    let b_id = b.device_id().unwrap();
    a.learn_peer_addr(&b_id, "Beta", b.node_addr().unwrap().unwrap())
        .unwrap();
    b.learn_peer_addr(&a_id, "Alpha", a.node_addr().unwrap().unwrap())
        .unwrap();

    // C is a member of the same vault (so every schedule includes it) but its
    // node is never started: its dials can only fail.
    let a_devices = a.list_devices(Some(vault_id.clone())).unwrap();
    assert!(
        a_devices
            .iter()
            .any(|device| device.name.as_deref() == Some("Offline")),
        "{a_devices:?}"
    );

    add_item(&a, &vault_id, "Pixel-to-iPhone-Sync", "pixel-secret-1");
    assert!(
        wait_until(|| item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
            .then_some(()))
        .is_some(),
        "the reachable peer never received the edit while the third was away"
    );

    add_item(&b, &vault_id, "iPhone-to-Pixel-Sync", "iphone-secret-2");
    assert!(
        wait_until(|| item_labels(&a, &vault_id)
            .iter()
            .any(|label| label == "iPhone-to-Pixel-Sync")
            .then_some(()))
        .is_some(),
        "the first peer never received the second's edit"
    );

    a.stop_network();
    b.stop_network();
    c.stop_network();
}

/// A device admitted while another member was away (its inviter went away
/// before relaying it) reaches that member by introducing itself: the unknown
/// key is answered with an introduce request, and the membership frames that
/// admit it are committed before any data.
#[test]
fn introduction_admits_a_member_the_inviter_never_relayed() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let c_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Alpha");
    let b = test_session(b_dir.path(), "Beta");
    let c = test_session(c_dir.path(), "Gamma");
    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let vault_key = VaultId::from_hex(&vault_id).unwrap();
    // B joins A; later B admits C while A is away, so A never saw C's card.
    b.pair_local(&a, vault_key).unwrap();
    c.pair_local(&b, vault_key).unwrap();

    start_network(&a, rendezvous.path());
    start_network(&c, rendezvous.path());
    let a_id = a.device_id().unwrap();
    c.learn_peer_addr(&a_id, "Alpha", a.node_addr().unwrap().unwrap())
        .unwrap();

    let a_devices = wait_until(|| {
        a.list_devices(Some(vault_id.clone()))
            .ok()
            .and_then(|devices| {
                devices
                    .iter()
                    .any(|device| device.name.as_deref() == Some("Gamma"))
                    .then_some(devices)
            })
    });
    assert!(
        a_devices.is_some(),
        "the away member never admitted the introduced device"
    );

    add_item(&a, &vault_id, "Pixel-to-iPhone-Sync", "pixel-secret-1");
    let report = c.sync_peers().unwrap();
    assert!(
        report
            .iter()
            .any(|peer| peer.device_id == a_id && peer.error.is_none()),
        "{report:?}"
    );
    assert!(
        wait_until(|| item_labels(&c, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
            .then_some(()))
        .is_some(),
        "the introduced device never received the member's item"
    );
    // Once introduced, the unknown key is a normal member: its own item flows
    // back to the member it introduced itself to.
    add_item(&c, &vault_id, "Gamma-to-Alpha-Sync", "gamma-secret-2");
    assert!(
        wait_until(|| item_labels(&a, &vault_id)
            .iter()
            .any(|label| label == "Gamma-to-Alpha-Sync")
            .then_some(()))
        .is_some(),
        "the member never received the introduced device's item"
    );
    a.stop_network();
    c.stop_network();
}

/// The UIs reload only when `sync_peers()` reports `received > 0`. An item
/// delivered by the background push loop (or an inbound push) must still be
/// reported by the next manual pass, exactly once.
#[test]
fn sync_peers_reports_frames_the_background_loop_already_committed() {
    let rendezvous = tempfile::tempdir().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = test_session(a_dir.path(), "Pixel 8a");
    let b = test_session(b_dir.path(), "iPhone 17e");
    let vault = a.create_vault("personal".into()).unwrap();
    let vault_id = vault.vault.id.clone();
    let vault_key = VaultId::from_hex(&vault_id).unwrap();
    b.pair_local(&a, vault_key).unwrap();
    start_network(&a, rendezvous.path());
    start_network(&b, rendezvous.path());
    let a_id = a.device_id().unwrap();
    let b_id = b.device_id().unwrap();
    a.learn_peer_addr(&b_id, "iPhone 17e", b.node_addr().unwrap().unwrap())
        .unwrap();
    b.learn_peer_addr(&a_id, "Pixel 8a", a.node_addr().unwrap().unwrap())
        .unwrap();

    add_item(&a, &vault_id, "Pixel-to-iPhone-Sync", "pixel-secret-1");
    assert!(
        wait_until(|| item_labels(&b, &vault_id)
            .iter()
            .any(|label| label == "Pixel-to-iPhone-Sync")
            .then_some(()))
        .is_some(),
        "the background push never delivered the item"
    );

    // The item is already committed: the manual pass must still tell the UI.
    let report = b.sync_peers().unwrap();
    let peer = report
        .iter()
        .find(|peer| peer.device_id == a_id)
        .unwrap_or_else(|| panic!("no report for the inviter: {report:?}"));
    assert!(peer.error.is_none(), "{report:?}");
    assert!(
        peer.received > 0,
        "the manual pass forgot frames the background loop committed: {report:?}"
    );

    // Nothing new arrived, so the next pass reports nothing.
    let report = b.sync_peers().unwrap();
    let peer = report
        .iter()
        .find(|peer| peer.device_id == a_id)
        .unwrap_or_else(|| panic!("no report for the inviter: {report:?}"));
    assert_eq!(peer.received, 0, "{report:?}");

    a.stop_network();
    b.stop_network();
}
