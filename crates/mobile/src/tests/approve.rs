use deadbolt_core::approve::{
    ApprovalRequest, AskTargetSpec, DecisionPayload, SEALED_DECISION_BYTES, VERSION,
    mailbox_epoch_key, new_request_id,
};
use deadbolt_core::v2::{DeviceKeys, Frame, KemSecret, RecoverySecret};
use deadbolt_core::{Author, Error, Field, FieldType, Vault};
use deadbolt_remote::approve as mailbox;
use deadbolt_remote::{ObjStore, Outbox, plan_push, push};

use super::{NOW, field, mem_remote, test_session};
use crate::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite, fetch_join,
    publish_offer, publish_welcome,
};
use crate::{MobileApprovalChoice, MobileError};

#[test]
fn cross_device_approvals_enforce_uv_irreversible_invalidation_eviction_and_fuzzy_ranking() {
    let (store, cfg) = mem_remote("mobile-approvals");
    let mac_keys = DeviceKeys::from_seed(&[0x61; 32]);
    let mac = Author::new(DeviceKeys::from_seed(&[0x61; 32]), NOW * 1000);
    let mac_id = mac.id();
    let root = RecoverySecret::from_bytes([0x62; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "work", "Work Mac").unwrap();

    mac_vault
        .transact(
            |w| {
                w.create_item_with(
                    &mac,
                    "api",
                    Some("OpenAI Eval Key".into()),
                    vec![
                        (
                            "credential".into(),
                            Field::new(FieldType::Secret, "sk-proj-eval-999"),
                        ),
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://api.openai.com"),
                        ),
                    ],
                    false,
                    vec!["openai".into()],
                )?;
                w.create_item(
                    &mac,
                    "login",
                    Some("Anthropic Console".into()),
                    vec![
                        (
                            "username".into(),
                            Field::new(FieldType::Text, "sam@example.com"),
                        ),
                        (
                            "password".into(),
                            Field::new(FieldType::Secret, "ant-pw-123"),
                        ),
                        (
                            "url".into(),
                            Field::new(FieldType::Url, "https://console.anthropic.com"),
                        ),
                    ],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "work".into(),
        inviter: mac.id().to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == deadbolt_core::v2::FrameKind::Member)
            .map(Frame::encode)
            .collect(),
    };
    crate::remote::run_async(publish_offer(&store, &invite, &offer)).unwrap();
    let store_bg = store.clone();
    let invite_bg = invite.clone();
    let cfg_bg = cfg.clone();
    let (tx_vault, rx_vault) = std::sync::mpsc::channel();
    let join_worker = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let j = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let (dev, label, kem, net, consent) = j.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev, kem, consent)?;
                        w.card(&mac, dev, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let all_frames: Vec<Frame> = mac_vault.frames().cloned().collect();
            let plan = plan_push(
                &mac_vault.id(),
                Outbox {
                    frames: all_frames,
                    ..Outbox::default()
                },
            )
            .unwrap();
            push(&store_bg, &plan).await.unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "work".into(),
                inviter: mac.id().to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(Frame::encode).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&store_bg, &invite_bg, &welcome).await?;
            tx_vault.send(mac_vault).unwrap();
            Ok(())
        })
    });
    phone
        .accept_qr_invite(invite.encode().unwrap().to_string(), NOW + 2)
        .unwrap();
    join_worker.join().unwrap().unwrap();
    let mac_vault = rx_vault.recv().unwrap();
    let epoch_key = mailbox_epoch_key(&mac_vault).unwrap();
    let phone_dev = deadbolt_core::DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();

    // --- Case 1: Uncached `Allow` fails closed, `Allow` without UV fails, `Deny` without UV works ---
    let req_kem_1 = KemSecret::from_bytes(&[0x71; 32]);
    let req1 = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 10) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("work".into()),
            item: "OpenAI Eval Key".into(),
            field: "credential".into(),
        }],
        destination: "https://api.openai.com/v1/responses".into(),
        carried: "Authorization: Bearer".into(),
        command: "python eval.py".into(),
        caller: "claude".into(),
        purpose: "run nightly eval".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem_1.public_key().as_bytes(),
        issued_unix: NOW + 10,
        expires_unix: NOW + 100,
    };
    let req1_hex = deadbolt_core::hex(&req1.req_id);
    let signed1 = req1.clone().sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        mailbox::put_request(&store, mac_vault.id(), &epoch_key, &signed1, NOW + 10)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })
    })
    .unwrap();

    assert!(matches!(
        phone.decide_approval(req1_hex.clone(), true, false, Vec::new(), true, NOW + 11),
        Err(MobileError::Conflict { .. })
    ));

    let inbox = phone.poll_pending_approvals(NOW + 12).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(
        phone
            .decide_approval(
                inbox[0].req_id.clone(),
                true,
                false,
                Vec::new(),
                false,
                NOW + 13
            )
            .unwrap_err(),
        MobileError::VerificationRequired
    );

    phone
        .decide_approval(
            inbox[0].req_id.clone(),
            false,
            false,
            Vec::new(),
            false,
            NOW + 14,
        )
        .unwrap();
    let deny_resp = crate::remote::run_async(async {
        Ok(
            mailbox::get_response(&store, mac_vault.id(), &req1, phone_dev, NOW + 15)
                .await
                .unwrap()
                .unwrap(),
        )
    })
    .unwrap();
    assert_eq!(
        deny_resp.response.sealed_decision.len(),
        SEALED_DECISION_BYTES
    );
    assert!(matches!(
        deny_resp.open(&req1, &req_kem_1, NOW + 15).unwrap(),
        DecisionPayload::Deny
    ));

    // --- Case 2: Fuzzy request -> ranked candidate + Face ID UV Allow ---
    let req_kem_2 = KemSecret::from_bytes(&[0x72; 32]);
    let req2 = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 20) * 1000).unwrap(),
        vault_hint: None,
        specs: vec![AskTargetSpec::Fuzzy {
            query: "openai".into(),
            destination_host: "api.openai.com".into(),
            kind_hint: Some("api".into()),
            field_hint: None,
        }],
        destination: "https://api.openai.com/v1/chat/completions".into(),
        carried: "Authorization: Bearer".into(),
        command: "bun run bench.ts".into(),
        caller: "opencode".into(),
        purpose: "benchmark model latency".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem_2.public_key().as_bytes(),
        issued_unix: NOW + 20,
        expires_unix: NOW + 110,
    };
    let signed2 = req2.clone().sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        mailbox::put_request(&store, mac_vault.id(), &epoch_key, &signed2, NOW + 20)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })
    })
    .unwrap();

    let inbox2 = phone.poll_pending_approvals(NOW + 22).unwrap();
    assert_eq!(inbox2.len(), 1);
    let top = &inbox2[0].candidates[0];
    phone
        .decide_approval(
            inbox2[0].req_id.clone(),
            true,
            true,
            vec![MobileApprovalChoice {
                vault_id: top.vault_id.clone(),
                item_id: top.item_id.clone(),
                field: top.field.clone(),
            }],
            true,
            NOW + 25,
        )
        .unwrap();

    let allow_resp = crate::remote::run_async(async {
        Ok(
            mailbox::get_response(&store, mac_vault.id(), &req2, phone_dev, NOW + 26)
                .await
                .unwrap()
                .unwrap(),
        )
    })
    .unwrap();
    let DecisionPayload::Allow { lease, grants } =
        allow_resp.open(&req2, &req_kem_2, NOW + 26).unwrap()
    else {
        panic!("expected Allow payload");
    };
    assert!(lease);
    assert_eq!(grants[0].secret.as_str(), "sk-proj-eval-999");

    // --- Case 3 (R2 Finding #5b): Drift/poison -> failed Allow -> repoll -> retry Allow STILL rejected (irreversible until expiry!), while Deny works without UV! ---
    let req_kem_3 = KemSecret::from_bytes(&[0x73; 32]);
    let req3 = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 30) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("work".into()),
            item: "OpenAI Eval Key".into(),
            field: "credential".into(),
        }],
        destination: "https://api.openai.com/v1/responses".into(),
        carried: "Authorization: Bearer".into(),
        command: "python swap.py".into(),
        caller: "claude".into(),
        purpose: "test irreversible poison".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem_3.public_key().as_bytes(),
        issued_unix: NOW + 30,
        expires_unix: NOW + 120,
    };
    let signed3 = req3.clone().sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        mailbox::put_request(&store, mac_vault.id(), &epoch_key, &signed3, NOW + 30)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })
    })
    .unwrap();

    let poll1 = phone.poll_pending_approvals(NOW + 31).unwrap();
    assert_eq!(poll1.len(), 1);
    let orig_item_id = poll1[0].exact_items[0].item_id.clone();

    // Swap `OpenAI Eval Key` to a different item!
    phone.delete_item(None, orig_item_id).unwrap();
    let swapped_item = phone
        .create_item(
            None,
            "api".into(),
            Some("OpenAI Eval Key".into()),
            vec![field("credential", "sk-swapped-evil-key")],
            false,
            Vec::new(),
        )
        .unwrap();

    // Poll 2 detects drift -> marks `req3` irreversibly invalidated until `expires_unix`!
    assert!(phone.poll_pending_approvals(NOW + 32).unwrap().is_empty());

    // First `Allow` attempt returns `Conflict` WITHOUT clearing the invalidation!
    assert!(matches!(
        phone.decide_approval(
            poll1[0].req_id.clone(),
            true,
            false,
            Vec::new(),
            true,
            NOW + 33
        ),
        Err(MobileError::Conflict { .. })
    ));

    // Re-polling AFTER failed `Allow` MUST NOT recreate a fresh snapshot for `req3`!
    assert!(phone.poll_pending_approvals(NOW + 34).unwrap().is_empty());

    // Retrying `Allow` STILL returns `Conflict`!
    assert!(matches!(
        phone.decide_approval(
            poll1[0].req_id.clone(),
            true,
            false,
            Vec::new(),
            true,
            NOW + 35
        ),
        Err(MobileError::Conflict { .. })
    ));

    // Meanwhile `Deny` without UV STILL succeeds cleanly!
    phone
        .decide_approval(
            poll1[0].req_id.clone(),
            false,
            false,
            Vec::new(),
            false,
            NOW + 36,
        )
        .unwrap();

    // --- Case 4 (R2 Finding #5a): Eviction -> target swap -> repoll -> old Allow rejected! ---
    // Cap snapshots at 1 and invalidated at 16 so a 2nd request evicts the 1st into `invalidated`.
    phone.set_approval_caps_for_test(1, 16);

    let req_kem_4 = KemSecret::from_bytes(&[0x74; 32]);
    let req4 = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 40) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("work".into()),
            item: "OpenAI Eval Key".into(),
            field: "credential".into(),
        }],
        destination: "https://api.openai.com/v1/responses".into(),
        carried: "Authorization: Bearer".into(),
        command: "python evict-a.py".into(),
        caller: "claude".into(),
        purpose: "eviction target".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem_4.public_key().as_bytes(),
        issued_unix: NOW + 40,
        expires_unix: NOW + 130,
    };
    let req4_hex = deadbolt_core::hex(&req4.req_id);
    let signed4 = req4.clone().sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        mailbox::put_request(&store, mac_vault.id(), &epoch_key, &signed4, NOW + 40)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })
    })
    .unwrap();

    // Poll caches `req4` in the sole snapshot slot.
    let p_ev1 = phone.poll_pending_approvals(NOW + 41).unwrap();
    assert_eq!(p_ev1.len(), 1);
    assert_eq!(p_ev1[0].req_id, req4_hex);

    // Post `req5` so polling `req4` + `req5` with `max_snapshots = 1` evicts `req4` into `invalidated`!
    let req_kem_5 = KemSecret::from_bytes(&[0x75; 32]);
    let req5 = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 42) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("work".into()),
            item: "Anthropic Console".into(),
            field: "password".into(),
        }],
        destination: "https://console.anthropic.com/v1/messages".into(),
        carried: "Authorization: Bearer".into(),
        command: "python evict-b.py".into(),
        caller: "claude".into(),
        purpose: "evictor request".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem_5.public_key().as_bytes(),
        issued_unix: NOW + 42,
        expires_unix: NOW + 130,
    };
    let req5_hex = deadbolt_core::hex(&req5.req_id);
    let signed5 = req5.clone().sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        mailbox::put_request(&store, mac_vault.id(), &epoch_key, &signed5, NOW + 42)
            .await
            .map_err(|e| MobileError::Network {
                message: e.to_string(),
            })
    })
    .unwrap();

    drop(phone.poll_pending_approvals(NOW + 43).unwrap());

    // Now swap `OpenAI Eval Key` (`req4`'s target) AND delete `req5` from the mailbox, then repoll!
    phone.delete_item(None, swapped_item.id).unwrap();
    phone
        .create_item(
            None,
            "api".into(),
            Some("OpenAI Eval Key".into()),
            vec![field("credential", "sk-post-eviction-evil-key")],
            false,
            Vec::new(),
        )
        .unwrap();
    let req5_path = format!("{}/a/{req5_hex}.req", mac_vault.id());
    crate::remote::run_async(async {
        store.delete(&req5_path).await.unwrap();
        Ok(())
    })
    .unwrap();

    // Re-polling MUST NOT recreate a fresh snapshot for evicted `req4`!
    let p_after_evict = phone.poll_pending_approvals(NOW + 45).unwrap();
    assert!(
        !p_after_evict.iter().any(|p| p.req_id == req4_hex),
        "evicted request must not be re-admitted before expiry!"
    );

    // Old `Allow` on `req4` MUST be rejected (`Conflict`) and stay rejected!
    assert!(matches!(
        phone.decide_approval(req4_hex.clone(), true, false, Vec::new(), true, NOW + 46),
        Err(MobileError::Conflict { .. })
    ));
    drop(phone.poll_pending_approvals(NOW + 47).unwrap());
    assert!(matches!(
        phone.decide_approval(req4_hex, true, false, Vec::new(), true, NOW + 48),
        Err(MobileError::Conflict { .. })
    ));
}

#[test]
fn lock_cancels_in_flight_poll_and_sync_in_under_one_second() {
    use std::time::{Duration, Instant};

    // 1. `poll_pending_approvals` against a 10 s-sleeping remote is aborted immediately by `lock()`.
    let dir1 = tempfile::tempdir().unwrap();
    let phone1 = test_session(dir1.path(), "Sam's iPhone");
    phone1.create_vault("work".into()).unwrap();
    let (_, slow_cfg) = super::slow_remote("slow-poll-10s", Duration::from_secs(10));
    phone1.set_remote(None, slow_cfg.clone()).unwrap();

    let bg_phone1 = phone1.clone();
    let poll_handle = std::thread::spawn(move || bg_phone1.poll_pending_approvals(NOW));
    std::thread::sleep(Duration::from_millis(80));

    let lock_started = Instant::now();
    phone1.lock();
    let lock_elapsed = lock_started.elapsed();
    assert!(
        lock_elapsed < Duration::from_secs(1),
        "lock() blocked for {lock_elapsed:?}"
    );
    assert!(phone1.is_locked());

    let poll_join_started = Instant::now();
    let poll_res = poll_handle.join().unwrap();
    assert!(
        poll_join_started.elapsed() < Duration::from_secs(1),
        "in-flight poll did not cancel promptly"
    );
    assert!(matches!(poll_res, Err(MobileError::Locked)));
    assert!(matches!(
        phone1.poll_pending_approvals(NOW + 1),
        Err(MobileError::Locked)
    ));
    assert!(matches!(phone1.list_vaults(), Err(MobileError::Locked)));

    // 2. `sync_and_repack` against the same 10 s-sleeping remote is also aborted immediately by `lock()`.
    let dir2 = tempfile::tempdir().unwrap();
    let phone2 = test_session(dir2.path(), "Sam's iPhone");
    phone2.create_vault("work".into()).unwrap();
    phone2.set_remote(None, slow_cfg).unwrap();

    let bg_phone2 = phone2.clone();
    let sync_handle = std::thread::spawn(move || bg_phone2.sync_and_repack(None, NOW));
    std::thread::sleep(Duration::from_millis(80));

    let lock2_started = Instant::now();
    phone2.lock();
    assert!(lock2_started.elapsed() < Duration::from_secs(1));
    let sync_res = sync_handle.join().unwrap();
    assert!(matches!(sync_res, Err(MobileError::Locked)));
    assert!(matches!(
        phone2.sync_and_repack(None, NOW + 1),
        Err(MobileError::Locked)
    ));
}

#[test]
fn poll_pending_approvals_uses_single_list_throttles_gc_and_isolates_vault_errors() {
    use deadbolt_remote::Call;

    let (broken_store, broken_cfg) = super::faulty_remote("poll-isolated-broken");
    let (healthy_store, healthy_cfg) = super::faulty_remote("poll-isolated-healthy");

    let mac_keys = DeviceKeys::from_seed(&[0x81; 32]);
    let mac = Author::new(DeviceKeys::from_seed(&[0x81; 32]), NOW * 1000);
    let mac_id = mac.id();
    let root = RecoverySecret::from_bytes([0x82; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "healthy", "Work Mac").unwrap();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "api",
                    Some("Prod Token".into()),
                    vec![(
                        "credential".into(),
                        Field::new(FieldType::Secret, "tok-live-777"),
                    )],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam's iPhone");

    // Vault A ("broken"): local vault whose remote fails every HTTP call.
    let broken_vault = phone.create_vault("broken".into()).unwrap();
    phone
        .set_remote(Some(broken_vault.vault.id.clone()), broken_cfg)
        .unwrap();
    broken_store.fail_next(100);

    // Pair Vault B ("healthy") with Work Mac over `healthy_store`.
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: healthy_cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "healthy".into(),
        inviter: mac_id.to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: NOW + INVITE_TTL_SECS,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == deadbolt_core::v2::FrameKind::Member)
            .map(Frame::encode)
            .collect(),
    };
    crate::remote::run_async(publish_offer(&healthy_store, &invite, &offer)).unwrap();
    let store_bg = healthy_store.clone();
    let invite_bg = invite.clone();
    let cfg_bg = healthy_cfg.clone();
    let (tx_v, rx_v) = std::sync::mpsc::channel();
    let joiner = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let j = loop {
                if let Some(j) = fetch_join(&store_bg, &invite_bg).await? {
                    break j;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            let (dev, label, kem, net, consent) = j.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev, kem, consent)?;
                        w.card(&mac, dev, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "healthy".into(),
                inviter: mac_id.to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(Frame::encode).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&store_bg, &invite_bg, &welcome).await?;
            tx_v.send(mac_vault).unwrap();
            Ok(())
        })
    });
    phone
        .accept_qr_invite(invite.encode().unwrap().to_string(), NOW + 2)
        .unwrap();
    joiner.join().unwrap().unwrap();
    let mac_vault = rx_v.recv().unwrap();
    let epoch_key = mailbox_epoch_key(&mac_vault).unwrap();
    let approve_prefix = format!("{}/a/", mac_vault.id());

    // Plant an expired approval request (NOW - 1000) + a live request (NOW + 5) in `healthy_store`.
    let old_id = new_request_id((NOW - 1_000) * 1000).unwrap();
    let old_path = deadbolt_remote::RemotePath::ApprovalRequest {
        vault: mac_vault.id(),
        req_id: old_id,
    }
    .to_name();
    let req_kem = KemSecret::from_bytes(&[0x83; 32]);
    let live_req = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 5) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("healthy".into()),
            item: "Prod Token".into(),
            field: "credential".into(),
        }],
        destination: "https://api.example.com/v1".into(),
        carried: "Authorization: Bearer".into(),
        command: "curl https://api.example.com/v1".into(),
        caller: "opencode".into(),
        purpose: "verify healthy vault isolation".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem.public_key().as_bytes(),
        issued_unix: NOW + 5,
        expires_unix: NOW + 120,
    };
    let live_hex = deadbolt_core::hex(&live_req.req_id);
    let signed_live = live_req.sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        healthy_store.put(&old_path, b"stale", true).await.unwrap();
        mailbox::put_request(
            &healthy_store,
            mac_vault.id(),
            &epoch_key,
            &signed_live,
            NOW + 5,
        )
        .await
        .unwrap();
        Ok(())
    })
    .unwrap();
    healthy_store.clear_calls();

    // Poll #1 at `NOW + 10`: Vault A fails LIST, Vault B still returns `live_req`,
    // issues ONLY 1 full `vault/a/` LIST (no second LIST for GC!), and GCs `old_path`.
    let p1 = phone.poll_pending_approvals(NOW + 10).unwrap();
    assert_eq!(p1.len(), 1);
    assert_eq!(p1[0].req_id, live_hex);
    let calls1 = healthy_store.calls();
    let root_lists1 = calls1
        .iter()
        .filter(|c| matches!(c, Call::List { prefix, .. } if *prefix == approve_prefix))
        .count();
    assert_eq!(
        root_lists1, 1,
        "expected exactly 1 mailbox LIST per poll, got {calls1:?}"
    );
    assert!(
        calls1
            .iter()
            .any(|c| matches!(c, Call::Delete { name } if *name == old_path)),
        "initial poll must GC expired object"
    );

    // Plant a second expired object and poll 15 s later (`NOW + 25` < `NOW + 10 + 60`):
    // GC must be throttled (zero DELETE calls, still 1 mailbox LIST).
    let old_id2 = new_request_id((NOW - 900) * 1000).unwrap();
    let old_path2 = deadbolt_remote::RemotePath::ApprovalRequest {
        vault: mac_vault.id(),
        req_id: old_id2,
    }
    .to_name();
    crate::remote::run_async(async {
        healthy_store
            .put(&old_path2, b"stale2", true)
            .await
            .unwrap();
        Ok(())
    })
    .unwrap();
    healthy_store.clear_calls();

    let p2 = phone.poll_pending_approvals(NOW + 25).unwrap();
    assert_eq!(p2.len(), 1);
    let calls2 = healthy_store.calls();
    let root_lists2 = calls2
        .iter()
        .filter(|c| matches!(c, Call::List { prefix, .. } if *prefix == approve_prefix))
        .count();
    assert_eq!(root_lists2, 1);
    assert!(
        !calls2.iter().any(|c| matches!(c, Call::Delete { .. })),
        "GC must be throttled within 60 s window: {calls2:?}"
    );

    // Poll at `NOW + 71` (>= 60 s since `NOW + 10`): `old_path2` is now GC-deleted!
    healthy_store.clear_calls();
    let _ = phone.poll_pending_approvals(NOW + 71).unwrap();
    let calls3 = healthy_store.calls();
    assert!(
        calls3
            .iter()
            .any(|c| matches!(c, Call::Delete { name } if *name == old_path2)),
        "GC must run again once 60 s throttle window elapses"
    );
}

#[test]
fn concurrent_approval_polls_isolate_stalled_vault_and_reserve_gc_upfront() {
    use deadbolt_remote::Call;
    use deadbolt_remote::path::area_prefix;
    use std::time::{Duration, Instant};

    struct ResetPollTimeout;
    impl Drop for ResetPollTimeout {
        fn drop(&mut self) {
            crate::approve::set_vault_poll_timeout_ms_for_test(8_000);
        }
    }
    let _reset = ResetPollTimeout;
    crate::approve::set_vault_poll_timeout_ms_for_test(150);

    // Vault A: stalled remote sleeping 5s (well past the 150ms per-vault timeout).
    let (_stalled_store, stalled_cfg) =
        super::slow_remote("stalled-poll-vault", Duration::from_secs(5));
    // Vault B: healthy remote with an expired object AND a live approval request.
    let (healthy_store, healthy_cfg) = super::faulty_remote("healthy-concurrent-poll-vault");

    let mac_keys = DeviceKeys::from_seed(&[0xa3; 32]);
    let mac = Author::new(DeviceKeys::from_seed(&[0xa3; 32]), NOW * 1000);
    let mac_id = mac.id();
    let root = RecoverySecret::from_bytes([0xa4; 32]);
    let (mut mac_vault, _) = Vault::create(&root, &mac, "healthy", "Work Mac").unwrap();
    mac_vault
        .transact(
            |w| {
                w.create_item(
                    &mac,
                    "api",
                    Some("Prod Token".into()),
                    vec![(
                        "credential".into(),
                        Field::new(FieldType::Secret, "sk-prod-concurrent-123"),
                    )],
                )
            },
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();

    let phone_dir = tempfile::tempdir().unwrap();
    let phone = test_session(phone_dir.path(), "Sam iPhone");
    phone.create_vault("stalled".into()).unwrap();
    phone
        .set_remote(Some("stalled".into()), stalled_cfg)
        .unwrap();

    // Pair phone into `mac_vault` (`healthy`).
    let invite = QrInvite::generate(
        mac_vault.id(),
        PairTransport::Remote {
            config: healthy_cfg.clone(),
        },
        NOW,
        INVITE_TTL_SECS,
    )
    .unwrap();
    let qr = invite.encode().unwrap().to_string();
    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: mac_vault.id().to_string(),
        vault_name: "healthy".into(),
        inviter: mac_id.to_string(),
        inviter_name: "Work Mac".into(),
        issued_unix: NOW,
        expires_unix: invite.expires_unix,
        member_frames: mac_vault
            .frames()
            .filter(|f| f.header().kind == deadbolt_core::v2::FrameKind::Member)
            .map(|f| f.encode())
            .collect(),
    };
    crate::remote::run_async(publish_offer(&healthy_store, &invite, &offer)).unwrap();
    let hs = healthy_store.clone();
    let inv_bg = invite.clone();
    let cfg_bg = healthy_cfg.clone();
    let pair_thread = std::thread::spawn(move || {
        crate::remote::run_async(async move {
            let join = loop {
                if let Some(j) = fetch_join(&hs, &inv_bg).await? {
                    break j;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            let (dev_id, label, kem, net, consent) = join.parse()?;
            mac_vault
                .transact(
                    |w| {
                        w.add(&mac, dev_id, kem, consent)?;
                        w.card(&mac, dev_id, net, &label)?;
                        Ok::<_, Error>(())
                    },
                    |_, _| Ok(()),
                )
                .unwrap();
            let welcome = PairWelcome {
                v: INVITE_VERSION,
                vault: mac_vault.id().to_string(),
                vault_name: "healthy".into(),
                inviter: mac_id.to_string(),
                inviter_name: "Work Mac".into(),
                frames: mac_vault.frames().map(|f| f.encode()).collect(),
                proofs: Vec::new(),
                base_pack: None,
                remote: Some(cfg_bg),
            };
            publish_welcome(&hs, &inv_bg, &welcome).await?;
            Ok(mac_vault)
        })
    });
    phone.accept_qr_invite(qr, NOW).unwrap();
    let mac_vault = pair_thread.join().unwrap().unwrap();

    let epoch_key = mailbox_epoch_key(&mac_vault).unwrap();
    let old_id = new_request_id((NOW - 1000) * 1000).unwrap();
    let old_path = deadbolt_remote::RemotePath::ApprovalRequest {
        vault: mac_vault.id(),
        req_id: old_id,
    }
    .to_name();
    let req_kem = KemSecret::from_bytes(&[0xa5; 32]);
    let live_req = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id((NOW + 5) * 1000).unwrap(),
        vault_hint: Some(mac_vault.id()),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("healthy".into()),
            item: "Prod Token".into(),
            field: "credential".into(),
        }],
        destination: "https://api.example.com/v1".into(),
        carried: "Authorization: Bearer".into(),
        command: "curl https://api.example.com/v1".into(),
        caller: "codex".into(),
        purpose: "concurrent poll test".into(),
        origin_device: mac_id,
        req_kem_pk: *req_kem.public_key().as_bytes(),
        issued_unix: NOW + 5,
        expires_unix: NOW + 120,
    };
    let live_hex = deadbolt_core::hex(&live_req.req_id);
    let signed_live = live_req.sign(mac_keys.sign_key()).unwrap();
    crate::remote::run_async(async {
        healthy_store.put(&old_path, b"stale", true).await.unwrap();
        mailbox::put_request(
            &healthy_store,
            mac_vault.id(),
            &epoch_key,
            &signed_live,
            NOW + 5,
        )
        .await
        .unwrap();
        Ok(())
    })
    .unwrap();
    healthy_store.clear_calls();

    // Two concurrent polls at `NOW + 10`:
    // 1. Vault A stalls for 5s, timing out at 150ms without starving Vault B.
    // 2. Upfront `last_gc_unix` reservation under the initial mutex ensures only ONE
    //    of the two concurrent polls runs `delete_expired` on `old_path`.
    // 3. Note: each poll issues 1 full-prefix `list_mailbox` LIST on `<vault>/a/`
    //    per vault, plus per-request `<req_id>.r.` response LISTs only when live
    //    pending requests exist.
    let started = Instant::now();
    let p_a = phone.clone();
    let p_b = phone.clone();
    let t1 = std::thread::spawn(move || p_a.poll_pending_approvals(NOW + 10));
    let t2 = std::thread::spawn(move || p_b.poll_pending_approvals(NOW + 10));
    let r1 = t1.join().unwrap().unwrap();
    let r2 = t2.join().unwrap().unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "stalled 5s vault must time out at 150ms without blocking healthy vault, took {elapsed:?}"
    );
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].req_id, live_hex);
    assert_eq!(r2.len(), 1);
    assert_eq!(r2[0].req_id, live_hex);

    let calls = healthy_store.calls();
    let approve_prefix = area_prefix(&mac_vault.id(), deadbolt_remote::Area::Approve);
    let full_lists = calls
        .iter()
        .filter(|c| matches!(c, Call::List { prefix, .. } if *prefix == approve_prefix))
        .count();
    assert_eq!(
        full_lists, 2,
        "2 concurrent polls must issue exactly 1 full `<vault>/a/` LIST each: {calls:?}"
    );
    let deletes = calls
        .iter()
        .filter(|c| matches!(c, Call::Delete { name } if *name == old_path))
        .count();
    assert_eq!(
        deletes, 1,
        "upfront GC reservation must prevent duplicate concurrent DELETE on {old_path}: {calls:?}"
    );
}
