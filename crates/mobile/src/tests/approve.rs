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
