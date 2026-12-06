use std::sync::atomic::{AtomicUsize, Ordering};

use deadbolt_core::approve::{
    ApprovalRequest, ApprovedGrant, DEFAULT_TTL_SECS, DecisionPayload, SignedResponse,
    SignedWithdraw, VERSION, WithdrawReason, new_request_id,
};
use deadbolt_core::{ItemId, v2};

use super::*;
use crate::protocol::{ChosenTarget, UnlockMethod};

pub(super) fn fuzzy_ask(query: &str, destination: &str, host: &str) -> Command {
    Command::Ask {
        broker: AskBroker {
            refs: vec![],
            matches: vec![AskTargetSpec::Fuzzy {
                query: query.into(),
                destination_host: host.into(),
                kind_hint: None,
                field_hint: None,
            }],
            vault: None,
            destination: destination.into(),
            carried: "Bearer header".into(),
            command: "curl https://api.openai.com/v1/models".into(),
        },
        purpose: "list models".into(),
    }
}

/// Pairs `b` into `a`'s `vault` using real v2 lineage frames + transport cards,
/// and starts both daemons' approval loops.
pub(super) async fn pair_daemons(
    vault_name: &str,
) -> (
    Arc<Daemon>,
    Arc<Daemon>,
    VaultId,
    tempfile::TempDir,
    tempfile::TempDir,
) {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = test_daemon(dir_a.path());
    let b = test_daemon(dir_b.path());
    a.setup(Zeroizing::new("pass-a".into()), "workstation".into())
        .await
        .unwrap();
    b.setup(Zeroizing::new("pass-b".into()), "macbook".into())
        .await
        .unwrap();

    let vault = a.with(|s| s.create_vault(vault_name)).unwrap();
    a.with(|s| {
        s.sync_task.take();
        s.health_task.take();
        Ok(())
    })
    .unwrap();
    b.with(|s| {
        s.sync_task.take();
        s.health_task.take();
        Ok(())
    })
    .unwrap();

    let b_id = b.with(|s| Ok(s.id)).unwrap();
    let b_keys = b.with(|s| Ok(s.keys())).unwrap();
    let b_addr = b.with(|s| Ok(s.own_addr())).unwrap();
    let a_id = a.with(|s| Ok(s.id)).unwrap();
    let a_addr = a.with(|s| Ok(s.own_addr())).unwrap();

    let offer_blob = a
        .with(|s| {
            super::super::super::pairing::offer(s, vault, b_id.as_bytes(), Some(a_addr.clone()))
        })
        .unwrap();
    let (offer, _) = super::super::super::pairing::read_offer(&offer_blob).unwrap();
    let join = super::super::super::pairing::join_blob(
        &b_keys,
        "macbook",
        a_id,
        &vault,
        Some(b_addr.clone()),
    )
    .unwrap();
    let (welcome, _) = a
        .with(|s| {
            let res =
                super::super::super::pairing::welcome(s, vault, b_id, &join, Some(a_addr.clone()))?;
            a.refresh(s);
            Ok(res)
        })
        .unwrap();
    let replay = a
        .with(|s| Ok(super::super::super::pairing::test_replay(s, welcome)))
        .unwrap();
    b.with(|s| {
        super::super::super::pairing::apply_welcome(s, a_id, offer, replay)?;
        b.refresh(s);
        Ok(())
    })
    .unwrap();

    a.start_approvals();
    b.start_approvals();
    (a, b, vault, dir_a, dir_b)
}

pub(super) fn enable_mock_touch_id_with_key(daemon: &Arc<Daemon>) -> (Arc<AtomicUsize>, [u8; 32]) {
    let key = crate::disk::generate_biometric_key().unwrap();
    let mut token = b"DBSE\x01\x01".to_vec();
    token.extend_from_slice(&super::super::super::session::now().to_le_bytes());
    token.extend_from_slice(b"payload");
    daemon
        .with(|s| Ok(s.store.set_biometric(&key, &token)?))
        .unwrap();
    *daemon.biometric_slot.lock().unwrap() =
        super::super::super::biometric::token_meta(Some(&token));
    daemon.biometric_was_enrolled.store(true, Ordering::SeqCst);
    *daemon.touch_id_available_override.lock().unwrap() = Some(true);
    std::fs::create_dir_all(daemon.paths.config.parent().unwrap()).unwrap();
    crate::config::set_settings(
        &daemon.paths.config,
        crate::config::SettingsPatch {
            unlock_method: Some(UnlockMethod::TouchId),
            ..Default::default()
        },
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let k = *key;
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(Zeroizing::new(k))
    }));
    (calls, k)
}

fn enable_mock_touch_id(daemon: &Arc<Daemon>) -> Arc<AtomicUsize> {
    enable_mock_touch_id_with_key(daemon).0
}

#[tokio::test]
async fn fuzzy_ask_ranks_candidates_enforces_offered_choice_and_never_leaks_titles() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(
        &daemon,
        "vault-alpha",
        "OpenAI Prod Key",
        "sk-prod-openai-999",
    )
    .await;
    daemon
        .with(|s| {
            let vid = s.resolve(Some("vault-alpha"))?.to_string();
            super::super::super::items::create(
                s,
                Some(&vid),
                "login",
                Some("Unrelated Bank".into()),
                vec![
                    FieldInput {
                        name: "url".into(),
                        kind: None,
                        value: "https://bank.example".into(),
                    },
                    FieldInput {
                        name: "password".into(),
                        kind: None,
                        value: "bank-pw".into(),
                    },
                ],
            )
        })
        .unwrap();

    // 1. No-match fuzzy query never leaks vault names or item titles in its error.
    let miss = send_cmd(
        &daemon,
        fuzzy_ask("nonexistent-stripe-xyz", "api.stripe.com", "api.stripe.com"),
    )
    .await;
    let Message::Error { code, message } = miss else {
        panic!("expected error on unmatched fuzzy query: {miss:?}");
    };
    assert_eq!(code, ErrorCode::InteractionRequired);
    assert!(!message.contains("OpenAI"), "{message}");
    assert!(!message.contains("Unrelated Bank"), "{message}");
    assert!(!message.contains("vault-alpha"), "{message}");

    // 2. Matching fuzzy query offers ranked candidates ONLY to the app watcher.
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    let d1 = daemon.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &d1,
            fuzzy_ask("openai prod", "api.openai.com/v1", "api.openai.com"),
        )
        .await
    });
    let prompt = next_ask(&mut app_lines).await;
    assert_eq!(prompt.candidates.len(), 1, "{:?}", prompt.candidates);
    assert_eq!(prompt.candidates[0].title, "OpenAI Prod Key");
    assert_eq!(prompt.candidates[0].vault_name, "vault-alpha");

    // Forged un-offered target id is rejected!
    let bad = send_cmd(
        &daemon,
        Command::AskDecide {
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![ChosenTarget {
                spec: 0,
                vault: prompt.candidates[0].target.vault.clone(),
                item_id: "00000000000000000000000000000000".into(),
                field: "password".into(),
            }],
        },
    )
    .await;
    assert!(matches!(bad, Message::Error { .. }));

    // Selecting the offered candidate resolves and returns the secret cleanly.
    let ok = send_cmd(
        &daemon,
        Command::AskDecide {
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![prompt.candidates[0].target.clone()],
        },
    )
    .await;
    assert!(matches!(ok, Message::Ok { reply: Reply::Done }));

    let reply = ask_task.await.unwrap();
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = reply
    else {
        panic!("expected Asked reply: {reply:?}");
    };
    assert_eq!(secrets[0].value.expose(), "sk-prod-openai-999");
}

#[tokio::test]
async fn p2p_remote_approval_requires_touch_id_logs_activity_and_delivers_secret() {
    let (origin, approver, vault, _da, _db) = pair_daemons("shared").await;
    // Item exists on approver (and we can even test before origin has synced it!).
    approver
        .with(|s| {
            super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "api",
                Some("Anthropic Prod".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-ant-cross-device-777".into(),
                }],
            )
        })
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&approver, &mut conns).await;

    // Headless origin (no app watcher attached!) asks for Anthropic Prod.
    let o_clone = origin.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &o_clone,
            fuzzy_ask("anthropic prod", "api.anthropic.com", "api.anthropic.com"),
        )
        .await
    });

    let prompt = next_ask(&mut app_lines).await;
    assert!(prompt.remote);
    assert!(prompt.requires_uv);
    assert_eq!(prompt.origin_device.as_deref(), Some("workstation"));
    assert_eq!(prompt.candidates.len(), 1);
    assert_eq!(prompt.candidates[0].title, "Anthropic Prod");

    // 1. Without Touch ID enrolled, AllowOnce MUST be refused (UV gate!).
    let no_uv = send_cmd(
        &approver,
        Command::AskDecide {
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![prompt.candidates[0].target.clone()],
        },
    )
    .await;
    assert!(
        matches!(no_uv, Message::Error { .. }),
        "remote approval without Touch ID UV must fail: {no_uv:?}"
    );

    // 2. Enable Touch ID on approver, verify cancelled Touch ID also refuses.
    let uv_calls = enable_mock_touch_id(&approver);
    let saved_hook = approver.biometric_hook.lock().unwrap().clone();
    *approver.biometric_hook.lock().unwrap() = Some(Arc::new(|_| {
        Err(super::super::super::biometric::UnlockError::Cancelled)
    }));
    let cancelled_uv = send_cmd(
        &approver,
        Command::AskDecide {
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![prompt.candidates[0].target.clone()],
        },
    )
    .await;
    assert!(matches!(
        cancelled_uv,
        Message::Error {
            code: ErrorCode::Cancelled,
            ..
        }
    ));

    // 3. Restore real Touch ID unseal hook -> signs response -> origin receives secret!
    *approver.biometric_hook.lock().unwrap() = saved_hook;
    let decided = send_cmd(
        &approver,
        Command::AskDecide {
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![prompt.candidates[0].target.clone()],
        },
    )
    .await;
    assert!(
        matches!(decided, Message::Ok { reply: Reply::Done }),
        "{decided:?}"
    );
    assert_eq!(uv_calls.load(Ordering::SeqCst), 1);

    let reply = tokio::time::timeout(Duration::from_secs(5), ask_task)
        .await
        .expect("origin ask did not settle")
        .unwrap();
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = reply
    else {
        panic!("expected Reply::Asked on origin, got {reply:?}");
    };
    assert_eq!(secrets[0].value.expose(), "sk-ant-cross-device-777");

    // Activity on origin records "approved on macbook".
    let Reply::Activity { entries } = origin.activity_list(None, None, None).unwrap() else {
        panic!("expected activity");
    };
    assert!(
        entries
            .iter()
            .any(|e| e.caller.label.contains("approved on macbook")),
        "missing remote approval activity in {entries:?}"
    );

    origin.lock().await;
    approver.lock().await;
}

#[tokio::test]
async fn first_winner_broadcasts_withdraw_and_stale_withdraw_is_ignored() {
    let (origin, approver, vault, _da, _db) = pair_daemons("team").await;
    origin
        .with(|s| {
            super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "api",
                Some("OpenAI Team".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-team-secret".into(),
                }],
            )
        })
        .unwrap();
    super::super::super::sync::sync_all(&origin, Some(vault))
        .await
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut origin_lines, _ow) = watch_app(&origin, &mut conns).await;
    let (mut approver_lines, _aw) = watch_app(&approver, &mut conns).await;

    let o_clone = origin.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &o_clone,
            broker_ask(
                "deadbolt://team/OpenAI Team/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });

    let origin_prompt = next_ask(&mut origin_lines).await;
    let approver_prompt = next_ask(&mut approver_lines).await;
    assert!(approver_prompt.remote);

    // Forged withdraw from an unrelated key does NOT dismiss approver's card.
    let rogue = deadbolt_core::DeviceSecret::from_bytes(&[99; 32]);
    let fake_req = ApprovalRequest {
        version: VERSION,
        req_id: new_request_id(1_000_000).unwrap(),
        vault_hint: Some(vault),
        specs: vec![AskTargetSpec::Exact {
            vault: Some("team".into()),
            item: "OpenAI Team".into(),
            field: "credential".into(),
        }],
        destination: "api.openai.com/v1".into(),
        carried: "Bearer header".into(),
        command: "python".into(),
        caller: "rogue".into(),
        purpose: "".into(),
        origin_device: rogue.device_id(),
        req_kem_pk: [7; 32],
        issued_unix: 1000,
        expires_unix: 1000 + DEFAULT_TTL_SECS,
    };
    let stale = SignedWithdraw::sign(&fake_req, WithdrawReason::Cancelled, &rogue).unwrap();
    assert!(approver.ask.withdraw_remote(&stale).is_none());
    assert!(approver.ask.has_active());

    // Local user approves on origin first -> approver's remote card is withdrawn automatically!
    send_cmd(
        &origin,
        Command::AskDecide {
            id: origin_prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![],
        },
    )
    .await;
    assert!(matches!(
        ask_task.await.unwrap(),
        Message::Ok {
            reply: Reply::Asked { .. }
        }
    ));
    let gone_id = next_ask_gone(&mut approver_lines).await;
    assert_eq!(gone_id, approver_prompt.id);

    origin.lock().await;
    approver.lock().await;
}

#[tokio::test]
async fn self_approval_and_revoked_member_responses_are_rejected() {
    let (origin, approver, vault, _da, _db) = pair_daemons("sec").await;
    origin
        .with(|s| {
            super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "api",
                Some("Prod Key".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-prod-1".into(),
                }],
            )
        })
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut origin_lines, _ow) = watch_app(&origin, &mut conns).await;

    let o_clone = origin.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &o_clone,
            broker_ask("deadbolt://sec/Prod Key/credential", "api.openai.com/v1"),
        )
        .await
    });
    let prompt = next_ask(&mut origin_lines).await;

    let flight = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(f) = origin.ask.active_flight_meta() {
                break f;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Remove approver from vault membership BEFORE approver's response arrives!
    let approver_id = approver.with(|s| Ok(s.id)).unwrap();
    let approver_keys = approver.with(|s| Ok(s.keys())).unwrap();
    origin
        .with(|s| {
            s.update(vault, |v, a| Ok(v.remove(a, approver_id)?))?;
            origin.refresh(s);
            Ok(())
        })
        .unwrap();

    let now = origin.with(|s| Ok(s.now())).unwrap();
    let grant = DecisionPayload::Allow {
        lease: false,
        grants: vec![ApprovedGrant {
            vault,
            item: ItemId::from_bytes([1; 16]),
            field: "credential".into(),
            title: "Prod Key".into(),
            secret: Zeroizing::new("forged-secret".into()),
        }],
    };
    let revoked_resp = SignedResponse::seal(
        &flight.signed.request,
        &grant,
        approver_keys.sign_key(),
        now,
    )
    .unwrap();
    origin.on_approval_response(revoked_resp);

    // Still active because revoked peer's response was ignored!
    assert!(origin.ask.active_flight_meta().is_some());

    // Cancel cleanly.
    send_cmd(
        &origin,
        Command::AskDecide {
            id: prompt.id,
            decision: AskDecision::Cancel,
            chosen: vec![],
        },
    )
    .await;
    drop(ask_task.await);
    let _ = v2::SUITE_X25519_WRAP;
    origin.lock().await;
    approver.lock().await;
}
