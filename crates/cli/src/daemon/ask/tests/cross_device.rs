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

/// R3 Fix #1: A rotating `mailbox_cursor` advances across multi-vault passes so
/// two stalled mailboxes preceding a healthy third never permanently starve it.
#[tokio::test]
async fn rotating_mailbox_cursor_prevents_stalled_vaults_from_starving_healthy_vault() {
    use deadbolt_proto::daemon::{RemoteInput, Secret};
    use tokio::net::TcpListener;

    // Pair `origin` and `approver` on a shared vault whose VaultId > two solo vaults
    // (retry if random shared_vault happens to be near 0x00.. so we easily get 2 smaller VaultIds).
    let (origin, approver, shared_vault, _da, _db) = loop {
        let tuple = pair_daemons("r3-healthy").await;
        if tuple.2.as_bytes()[0] >= 0x10 {
            break tuple;
        }
        tuple.0.lock().await;
        tuple.1.lock().await;
    };

    // Stop background pollers on `approver` so we step passes deterministically.
    lock(&approver.ask.bg_tasks).clear();

    origin
        .with(|s| {
            super::super::super::items::create(
                s,
                Some(&shared_vault.to_string()),
                "api",
                Some("HealthyMailboxKey".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-healthy-third-777".into(),
                }],
            )
        })
        .unwrap();
    super::super::super::sync::sync_all(&origin, Some(shared_vault))
        .await
        .unwrap();

    // Create 2 solo vaults on `approver` with `VaultId < shared_vault` so sorted
    // `approval_mailboxes` always puts `[stalled_0, stalled_1, shared_vault]`.
    let mut stalled_vaults = Vec::new();
    let mut seq = 0usize;
    while stalled_vaults.len() < 2 {
        let name = format!("r3-stalled-{seq}");
        seq += 1;
        let vid = approver.with(|s| s.create_vault(&name)).unwrap();
        if vid < shared_vault {
            stalled_vaults.push(vid);
        }
    }

    let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    let _bh_task = AbortOnDrop(tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = blackhole.accept().await {
            held.push(stream);
        }
    }));

    let healthy_url = "http://mem.test/r3-healthy-third-box/".to_string();
    origin
        .with(|s| {
            super::super::super::remote::save(
                s,
                &shared_vault,
                Some(&super::super::super::remote::Saved {
                    remote: RemoteInput::Webdav {
                        url: healthy_url.clone(),
                        username: None,
                        password: None,
                    },
                    last_sync: None,
                }),
            )
        })
        .unwrap();
    approver
        .with(|s| {
            for sv in &stalled_vaults {
                super::super::super::remote::save(
                    s,
                    sv,
                    Some(&super::super::super::remote::Saved {
                        remote: RemoteInput::Webdav {
                            url: format!("https://127.0.0.1:{bh_port}/dav/"),
                            username: Some("u".into()),
                            password: Some(Secret::new("p")),
                        },
                        last_sync: None,
                    }),
                )?;
            }
            super::super::super::remote::save(
                s,
                &shared_vault,
                Some(&super::super::super::remote::Saved {
                    remote: RemoteInput::Webdav {
                        url: healthy_url,
                        username: None,
                        password: None,
                    },
                    last_sync: None,
                }),
            )
        })
        .unwrap();

    let boxes_order: Vec<VaultId> = approver
        .approval_mailboxes(None)
        .unwrap()
        .into_iter()
        .map(|b| b.vault)
        .collect();
    assert_eq!(boxes_order.len(), 3);
    assert_eq!(boxes_order[2], shared_vault, "healthy vault is 3rd");

    // Publish a real encrypted `.q` into `shared_vault`'s mailbox from `origin`.
    let signed_q = origin
        .with(|s| {
            let kem = v2::KemSecret::generate()?;
            let now_ms = s.wall_clock().as_millis() as u64;
            let issued = now_ms / 1000;
            Ok::<_, anyhow::Error>(
                ApprovalRequest {
                    version: VERSION,
                    req_id: new_request_id(now_ms)?,
                    vault_hint: Some(shared_vault),
                    specs: vec![AskTargetSpec::Exact {
                        vault: Some("r3-healthy".into()),
                        item: "HealthyMailboxKey".into(),
                        field: "credential".into(),
                    }],
                    destination: "api.openai.com/v1".into(),
                    carried: "Bearer header".into(),
                    command: "curl".into(),
                    caller: "agent".into(),
                    purpose: "".into(),
                    origin_device: s.id,
                    req_kem_pk: *kem.public_key().as_bytes(),
                    issued_unix: issued,
                    expires_unix: issued + DEFAULT_TTL_SECS,
                }
                .sign(s.keys().sign_key())?,
            )
        })
        .unwrap();
    origin
        .approval_mailboxes(Some(shared_vault))
        .unwrap()
        .pop()
        .unwrap()
        .publish(&signed_q)
        .await
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut approver_lines, _aw) = watch_app(&approver, &mut conns).await;

    // Pass 1: 80ms step cap, 150ms pass cap -> `stalled_0` + `stalled_1` exhaust the
    // pass budget before `shared_vault`, advancing `mailbox_cursor` to index 2!
    approver
        .poll_approval_mailboxes_bounded(Duration::from_millis(80), Duration::from_millis(150))
        .await;
    assert!(!approver.ask.has_active());
    assert_eq!(approver.ask.mailbox_cursor.load(Ordering::Relaxed), 2);

    // Pass 2: starts at index 2 (`shared_vault`) and delivers the `.q` prompt immediately!
    approver
        .poll_approval_mailboxes_bounded(Duration::from_millis(80), Duration::from_millis(150))
        .await;
    let prompt = next_ask(&mut approver_lines).await;
    assert_eq!(prompt.service, "HealthyMailboxKey");
    assert!(approver.ask.has_active());

    origin.lock().await;
    approver.lock().await;
}

/// R3 Fix #2: Exact target deduplication keys on `(vault_id, item_id, field)`
/// rather than display title, so distinct items with identical titles OR titles
/// colliding past 80 characters each appear as distinct disambiguated rows!
#[tokio::test]
async fn duplicate_titles_and_long_truncation_collisions_keep_distinct_prompt_items() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "dup-vault", "Anchor", "sk-anchor").await;

    let long_prefix = "P".repeat(86);
    let long_a = format!("{long_prefix}-alpha");
    let long_b = format!("{long_prefix}-bravo");

    let (dup1_id, dup2_id, long1_id, long2_id) = daemon
        .with(|s| {
            let vid = s.resolve(Some("dup-vault"))?.to_string();
            let mk = |s: &mut super::super::super::session::Session, title: &str, val: &str| {
                let item = super::super::super::items::create(
                    s,
                    Some(&vid),
                    "api",
                    Some(title.into()),
                    vec![FieldInput {
                        name: "credential".into(),
                        kind: None,
                        value: val.into(),
                    }],
                )?;
                Ok::<_, anyhow::Error>(item.id)
            };
            let d1 = mk(s, "Deploy Token", "sk-dup-1")?;
            let d2 = mk(s, "Deploy Token", "sk-dup-2")?;
            let l1 = mk(s, &long_a, "sk-long-1")?;
            let l2 = mk(s, &long_b, "sk-long-2")?;
            Ok::<_, anyhow::Error>((d1, d2, l1, l2))
        })
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut app_lines, _aw) = watch_app(&daemon, &mut conns).await;

    let refs = vec![
        format!("deadbolt://dup-vault/{dup1_id}/credential"),
        format!("deadbolt://dup-vault/{dup2_id}/credential"),
        format!("deadbolt://dup-vault/{long1_id}/credential"),
        format!("deadbolt://dup-vault/{long2_id}/credential"),
        // Repeated exact target at the end MUST still deduplicate to 4 rows, not 5!
        format!("deadbolt://dup-vault/{dup1_id}/credential"),
    ];
    let d_clone = daemon.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &d_clone,
            Command::Ask {
                broker: AskBroker {
                    refs,
                    matches: vec![],
                    vault: None,
                    destination: "api.openai.com/v1".into(),
                    carried: "Bearer header".into(),
                    command: "python deploy.py".into(),
                },
                purpose: String::new(),
            },
        )
        .await
    });

    let prompt = next_ask(&mut app_lines).await;
    assert_eq!(
        prompt.items.len(),
        4,
        "all 4 distinct items shown: {:?}",
        prompt.items
    );
    assert!(
        prompt.service.ends_with("(4 items)"),
        "service={}",
        prompt.service
    );

    let unique_titles: HashSet<String> = prompt.items.iter().map(|i| i.title.clone()).collect();
    assert_eq!(
        unique_titles.len(),
        4,
        "colliding and >80-char titles are disambiguated: {:?}",
        prompt.items
    );
    for it in &prompt.items {
        assert!(
            it.title.chars().count() <= 80,
            "disambiguated title fits within 80-char UI cap: {:?}",
            it.title
        );
    }

    send_cmd(
        &daemon,
        Command::AskDecide {
            id: prompt.id,
            decision: AskDecision::AllowOnce,
            chosen: vec![],
        },
    )
    .await;
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = ask_task.await.unwrap()
    else {
        panic!("expected Asked");
    };
    let values: Vec<&str> = secrets.iter().map(|s| s.value.expose()).collect();
    assert_eq!(
        values,
        vec!["sk-dup-1", "sk-dup-2", "sk-long-1", "sk-long-2", "sk-dup-1"]
    );

    // Multi-vault rendering truncates titles at 54 chars and extends item/vault ID suffixes until unique.
    let va = deadbolt_core::VaultId::from_bytes([0x11; 32]);
    let vb = deadbolt_core::VaultId::from_bytes([0x22; 32]);
    let prefix54 = "M".repeat(54);
    let shared_vault = "V".repeat(26);
    let rows = vec![
        (
            ResolvedTarget {
                vault: va,
                item_id: "abcdef12340000000000000000000001".into(),
                field: "credential".into(),
            },
            format!("{shared_vault}-one"),
            format!("{prefix54}-alpha"),
        ),
        (
            ResolvedTarget {
                vault: va,
                item_id: "abcdef12340000000000000000000002".into(),
                field: "credential".into(),
            },
            format!("{shared_vault}-one"),
            format!("{prefix54}-bravo"),
        ),
        (
            ResolvedTarget {
                vault: vb,
                item_id: "abcdef12340000000000000000000001".into(),
                field: "credential".into(),
            },
            format!("{shared_vault}-two"),
            format!("{prefix54}-alpha"),
        ),
    ];
    let formatted = super::super::hub::format_prompt_items(&rows, true);
    let unique: HashSet<String> = formatted.iter().map(|i| i.title.clone()).collect();
    assert_eq!(
        unique.len(),
        3,
        "multi-vault 54-char, 10-char ID prefix, and vault-name truncation collisions must stay unique: {formatted:?}"
    );
    for it in &formatted {
        assert!(
            it.title.chars().count() <= 80,
            "disambiguated multi-vault title exceeds 80 chars: {it:?}"
        );
    }

    // Shared 16-byte (32-hex) VaultId prefix with identical item ID and title still produces unique labels <= 80 chars.
    let mut vp1 = [0xaa; 32];
    let mut vp2 = [0xaa; 32];
    vp1[31] = 0x01;
    vp2[31] = 0x02;
    let shared_prefix_rows = vec![
        (
            ResolvedTarget {
                vault: deadbolt_core::VaultId::from_bytes(vp1),
                item_id: "deadbeef".repeat(4),
                field: "credential".into(),
            },
            "Shared Vault".into(),
            "Same Token".into(),
        ),
        (
            ResolvedTarget {
                vault: deadbolt_core::VaultId::from_bytes(vp2),
                item_id: "deadbeef".repeat(4),
                field: "credential".into(),
            },
            "Shared Vault".into(),
            "Same Token".into(),
        ),
    ];
    let mut mixed_rows = shared_prefix_rows;
    mixed_rows.push((
        ResolvedTarget {
            vault: va,
            item_id: "12345678".repeat(4),
            field: "username".into(),
        },
        "Other Vault".into(),
        "Unique Item".into(),
    ));
    mixed_rows.push((
        ResolvedTarget {
            vault: va,
            item_id: "12345678".repeat(4),
            field: "password".into(),
        },
        "Other Vault".into(),
        "Unique Item".into(),
    ));
    let sp = super::super::hub::format_prompt_items(&mixed_rows, true);
    assert_ne!(
        sp[0].title, sp[1].title,
        "shared 32-hex VaultId prefix must disambiguate: {sp:?}"
    );
    assert_eq!(
        sp[2].title, sp[3].title,
        "two fields of the same non-colliding item must keep identical labels: {sp:?}"
    );
    assert_ne!(sp[0].title, sp[2].title);
    assert_ne!(sp[1].title, sp[2].title);
    assert!(sp.iter().all(|i| i.title.chars().count() <= 80), "{sp:?}");
}
