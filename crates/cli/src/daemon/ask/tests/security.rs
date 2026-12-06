use deadbolt_core::v2::NetPublic;
use deadbolt_proto::daemon::{RemoteInput, Secret};
use tokio::net::TcpListener;

use deadbolt_core::approve::{
    ApprovalRequest, ApprovedGrant, DEFAULT_TTL_SECS, DecisionPayload, SignedResponse, VERSION,
    new_request_id,
};
use deadbolt_core::{ItemId, v2};

use super::cross_device::{fuzzy_ask, pair_daemons};
use super::*;

fn multi_ask(refs: &[&str], destination: &str) -> Command {
    Command::Ask {
        broker: AskBroker {
            refs: refs.iter().map(|s| (*s).to_string()).collect(),
            matches: vec![],
            vault: None,
            destination: destination.into(),
            carried: "Bearer header".into(),
            command: "python bench.py".into(),
        },
        purpose: "multi-secret run".into(),
    }
}

/// Fix #1: Evicting a member leaves it in `admitted_nets()` for sync-repair
/// frames while immediately stripping it from `active_approval_nets()` and the
/// `APPROVE_ALPN` transport gate.
#[tokio::test]
async fn evicted_peer_keeps_sync_repair_admission_while_blocked_from_approve_alpn() {
    let (origin, evicted, vault, _da, _db) = pair_daemons("gate-sec").await;
    let evicted_id = evicted.with(|s| Ok(s.id)).unwrap();
    let evicted_net = evicted
        .with(|s| Ok(*s.keys().net_key().public_key().as_bytes()))
        .unwrap();
    let origin_addr = origin.with(|s| Ok(s.node.addr())).unwrap();

    origin
        .with(|s| {
            s.update(vault, |v, a| Ok(v.remove(a, evicted_id)?))?;
            origin.refresh(s);
            assert!(
                s.admitted_nets()
                    .contains(&NetPublic::from_bytes(evicted_net)),
                "removed device remains in admitted_nets for sync-repair"
            );
            assert!(
                !s.active_approval_nets()
                    .contains(&NetPublic::from_bytes(evicted_net)),
                "removed device is excluded from active_approval_nets"
            );
            Ok(())
        })
        .unwrap();

    let (evicted_node, signed) = evicted
        .with(|s| {
            let kem = v2::KemSecret::generate()?;
            let now_ms = s.wall_clock().as_millis() as u64;
            let issued = now_ms / 1000;
            let req = ApprovalRequest {
                version: VERSION,
                req_id: new_request_id(now_ms)?,
                vault_hint: Some(vault),
                specs: vec![AskTargetSpec::Exact {
                    vault: Some("gate-sec".into()),
                    item: "Secret".into(),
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
            .sign(s.keys().sign_key())?;
            Ok::<_, anyhow::Error>((s.node.clone(), req))
        })
        .unwrap();

    assert!(
        evicted_node
            .push_approval_request(origin_addr, &signed)
            .await
            .is_err(),
        "evicted peer must be rejected at APPROVE_ALPN handshake"
    );

    origin.lock().await;
    evicted.lock().await;
}

/// Fix #2: Remote exact grants reject substituted item IDs on title-based
/// unsynced asks, reject passkey `private-key` fields and mismatched values,
/// and accept unsynced exact grants ONLY when the spec named the full `ItemId`.
#[tokio::test]
async fn remote_exact_grants_enforce_full_id_when_unsynced_and_reject_private_keys() {
    let (origin, approver, vault, _da, _db) = pair_daemons("exact-bind").await;
    let approver_keys = approver.with(|s| Ok(s.keys())).unwrap();

    // 1. Unsynced title-based exact ask (`item = "Unsynced Title"`) MUST reject
    // an unverifiable remote item ID substitution!
    let o1 = origin.clone();
    let title_ask = tokio::spawn(async move {
        send_cmd(
            &o1,
            broker_ask(
                "deadbolt://exact-bind/Unsynced Title/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });
    let meta = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(m) = origin.ask.active_flight_meta() {
                break m;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let now = origin.with(|s| Ok(s.now())).unwrap();
    let forged = SignedResponse::seal(
        &meta.signed.request,
        &DecisionPayload::Allow {
            lease: false,
            grants: vec![ApprovedGrant {
                vault,
                item: ItemId::from_bytes([0x42; 16]),
                field: "credential".into(),
                title: "Substituted Secret".into(),
                secret: Zeroizing::new("sk-wrong-item".into()),
            }],
        },
        approver_keys.sign_key(),
        now,
    )
    .unwrap();
    origin.on_approval_response(forged);
    assert!(
        origin.ask.active_flight_meta().is_some(),
        "unverifiable title-to-ID grant must be rejected when unsynced"
    );
    origin.retire_asks_for_shutdown().await;
    drop(title_ask.await);
    origin.start_approvals();

    // 2. Unsynced full 32-hex ItemId exact ask rejects `private-key` and wrong ID,
    // then accepts the exact matching `ItemId`!
    let exact_id = ItemId::from_bytes([0x7a; 16]);
    let o2 = origin.clone();
    let id_ref = format!("deadbolt://exact-bind/{exact_id}/private-key");
    let pk_ask =
        tokio::spawn(async move { send_cmd(&o2, broker_ask(&id_ref, "api.openai.com/v1")).await });
    let pk_meta = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(m) = origin.ask.active_flight_meta() {
                break m;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let pk_resp = SignedResponse::seal(
        &pk_meta.signed.request,
        &DecisionPayload::Allow {
            lease: false,
            grants: vec![ApprovedGrant {
                vault,
                item: exact_id,
                field: "private-key".into(),
                title: "Passkey".into(),
                secret: Zeroizing::new("pkcs8-bytes".into()),
            }],
        },
        approver_keys.sign_key(),
        now,
    )
    .unwrap();
    origin.on_approval_response(pk_resp);
    assert!(
        origin.ask.active_flight_meta().is_some(),
        "private-key field must never be accepted over remote grant"
    );
    origin.retire_asks_for_shutdown().await;
    drop(pk_ask.await);
    origin.start_approvals();

    let o3 = origin.clone();
    let ok_ref = format!("deadbolt://exact-bind/{exact_id}/credential");
    let ok_ask =
        tokio::spawn(async move { send_cmd(&o3, broker_ask(&ok_ref, "api.openai.com/v1")).await });
    let ok_meta = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(m) = origin.ask.active_flight_meta() {
                break m;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Mismatched ItemId rejected:
    let wrong_id_resp = SignedResponse::seal(
        &ok_meta.signed.request,
        &DecisionPayload::Allow {
            lease: false,
            grants: vec![ApprovedGrant {
                vault,
                item: ItemId::from_bytes([0x7b; 16]),
                field: "credential".into(),
                title: "Other".into(),
                secret: Zeroizing::new("sk-wrong".into()),
            }],
        },
        approver_keys.sign_key(),
        now,
    )
    .unwrap();
    origin.on_approval_response(wrong_id_resp);
    assert!(origin.ask.active_flight_meta().is_some());

    // Exact matching 32-hex ItemId accepted:
    let right_id_resp = SignedResponse::seal(
        &ok_meta.signed.request,
        &DecisionPayload::Allow {
            lease: false,
            grants: vec![ApprovedGrant {
                vault,
                item: exact_id,
                field: "credential".into(),
                title: "Synced-Soon Key".into(),
                secret: Zeroizing::new("sk-verified-id-123".into()),
            }],
        },
        approver_keys.sign_key(),
        now,
    )
    .unwrap();
    origin.on_approval_response(right_id_resp);
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = ok_ask.await.unwrap()
    else {
        panic!("expected Reply::Asked for verified full ItemId");
    };
    assert_eq!(secrets[0].value.expose(), "sk-verified-id-123");

    origin.lock().await;
    approver.lock().await;
}

/// Fix #4: Coalesced concurrent asks with `[A, B]`, `[B, A]`, and repeated `[A, B, A]`
/// share one prompt while delivering each waiter's exact requested positional order!
#[tokio::test]
async fn coalesced_waiters_preserve_per_waiter_order_and_repeated_refs() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "ops", "KeyAlpha", "secret-alpha-111").await;
    daemon
        .with(|s| {
            let vid = s.resolve(Some("ops"))?.to_string();
            super::super::super::items::create(
                s,
                Some(&vid),
                "api",
                Some("KeyBravo".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "secret-bravo-222".into(),
                }],
            )
        })
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut app_lines, _aw) = watch_app(&daemon, &mut conns).await;

    let ref_a = "deadbolt://ops/KeyAlpha/credential";
    let ref_b = "deadbolt://ops/KeyBravo/credential";

    let d1 = daemon.clone();
    let w1 = tokio::spawn(async move {
        send_cmd(&d1, multi_ask(&[ref_a, ref_b], "api.openai.com/v1")).await
    });
    let prompt = next_ask(&mut app_lines).await;

    let d2 = daemon.clone();
    let w2 = tokio::spawn(async move {
        send_cmd(&d2, multi_ask(&[ref_b, ref_a], "api.openai.com/v1")).await
    });
    let d3 = daemon.clone();
    let w3 = tokio::spawn(async move {
        send_cmd(&d3, multi_ask(&[ref_a, ref_b, ref_a], "api.openai.com/v1")).await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    send_cmd(
        &daemon,
        Command::AskDecide {
            id: prompt.id,
            decision: AskDecision::AllowSession,
            chosen: vec![],
        },
    )
    .await;

    let vals = |msg: Message| -> Vec<String> {
        let Message::Ok {
            reply: Reply::Asked { secrets, .. },
        } = msg
        else {
            panic!("expected Asked: {msg:?}");
        };
        secrets
            .into_iter()
            .map(|s| s.value.expose().to_string())
            .collect()
    };
    assert_eq!(
        vals(w1.await.unwrap()),
        vec!["secret-alpha-111", "secret-bravo-222"]
    );
    assert_eq!(
        vals(w2.await.unwrap()),
        vec!["secret-bravo-222", "secret-alpha-111"]
    );
    assert_eq!(
        vals(w3.await.unwrap()),
        vec!["secret-alpha-111", "secret-bravo-222", "secret-alpha-111"]
    );

    // Subsequent `[B, A]` hits the 15m lease and STILL preserves `[B, A]` order!
    let leased = send_cmd(&daemon, multi_ask(&[ref_b, ref_a], "api.openai.com/v1")).await;
    assert_eq!(vals(leased), vec!["secret-bravo-222", "secret-alpha-111"]);
}

/// Fix #5 & #12: Long fuzzy queries do not truncate into lease collisions,
/// oversized inputs fail closed, and pre-approval errors never leak item titles.
#[tokio::test]
async fn untruncated_fuzzy_scope_and_blind_pre_approval_errors() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(
        &daemon,
        "privvault",
        "Billing TopSecret Title",
        "sk-billing-secret",
    )
    .await;
    let short_prefix = daemon
        .with(|s| {
            let vid = s.resolve(Some("privvault"))?;
            let id = s
                .vault(&vid)
                .items_without_files()
                .into_iter()
                .next()
                .unwrap()
                .id
                .to_string();
            Ok(id[..6].to_string())
        })
        .unwrap();

    // Missing field by 6-hex prefix MUST NOT leak "Billing TopSecret Title" or "credential"!
    let bad_field = send_cmd(
        &daemon,
        broker_ask(
            &format!("deadbolt://privvault/{short_prefix}/nonexistent"),
            "api.stripe.com/v1",
        ),
    )
    .await;
    let Message::Error { message, .. } = bad_field else {
        panic!("expected error: {bad_field:?}");
    };
    assert!(!message.contains("Billing TopSecret Title"), "{message}");
    assert!(!message.contains("privvault"), "{message}");

    // Oversized fuzzy query (>512 bytes) fails closed.
    let huge = "q".repeat(600);
    let over = send_cmd(
        &daemon,
        fuzzy_ask(&huge, "api.stripe.com", "api.stripe.com"),
    )
    .await;
    assert!(matches!(over, Message::Error { .. }));

    // Two 200-char fuzzy queries sharing a 180-char prefix produce distinct lease scopes!
    let prefix = "billing ".repeat(23); // 184 chars (> 140 display truncation!)
    let q1 = format!("{prefix}alpha");
    let q2 = format!("{prefix}bravo");
    let mut conns = JoinSet::new();
    let (mut app_lines, _aw) = watch_app(&daemon, &mut conns).await;

    let d1 = daemon.clone();
    let q1_clone = q1.clone();
    let t1 = tokio::spawn(async move {
        send_cmd(
            &d1,
            fuzzy_ask(&q1_clone, "api.stripe.com", "api.stripe.com"),
        )
        .await
    });
    let p1 = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            id: p1.id,
            decision: AskDecision::AllowSession,
            chosen: vec![p1.candidates[0].target.clone()],
        },
    )
    .await;
    assert!(matches!(t1.await.unwrap(), Message::Ok { .. }));

    // Exact same `q1` hits the 15m lease immediately without prompting:
    assert!(matches!(
        send_cmd(&daemon, fuzzy_ask(&q1, "api.stripe.com", "api.stripe.com")).await,
        Message::Ok { .. }
    ));

    // `q2` differs ONLY past char 184 -> MUST NOT match `q1`'s lease!
    let d2 = daemon.clone();
    let t2 = tokio::spawn(async move {
        send_cmd(&d2, fuzzy_ask(&q2, "api.stripe.com", "api.stripe.com")).await
    });
    let p2 = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            id: p2.id,
            decision: AskDecision::Cancel,
            chosen: vec![],
        },
    )
    .await;
    assert!(matches!(
        t2.await.unwrap(),
        Message::Error {
            code: ErrorCode::Cancelled,
            ..
        }
    ));
}

/// Fix #8, #9, #10, #11:
/// - Remote `Deny` works without Touch ID, seals `DecisionPayload::Deny`, wins
///   first-answer-wins, and triggers origin 60s deny cooldown.
/// - Stalled HTTP mailbox never blocks live P2P settlement or lock withdrawal.
/// - Daemon-owned expiry timer retires unanswered incoming remote prompts.
#[tokio::test]
async fn remote_deny_cooldown_stalled_mailbox_isolation_and_daemon_expiry() {
    let (origin, approver, vault, _da, _db) = pair_daemons("resilience").await;
    origin
        .with(|s| {
            super::super::super::items::create(
                s,
                Some(&vault.to_string()),
                "api",
                Some("Resilience Key".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-resilience-999".into(),
                }],
            )
        })
        .unwrap();
    super::super::super::sync::sync_all(&origin, Some(vault))
        .await
        .unwrap();

    // Configure a blackhole TCP listener as `origin`'s WebDAV remote so every
    // mailbox HTTP call stalls forever!
    let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_port = blackhole.local_addr().unwrap().port();
    let _bh_task = AbortOnDrop(tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = blackhole.accept().await {
            held.push(stream);
        }
    }));
    origin
        .with(|s| {
            super::super::super::remote::save(
                s,
                &vault,
                Some(&super::super::super::remote::Saved {
                    remote: RemoteInput::Webdav {
                        url: format!("http://127.0.0.1:{bh_port}/dav/"),
                        username: Some("u".into()),
                        password: Some(Secret::new("p")),
                    },
                    last_sync: None,
                }),
            )
        })
        .unwrap();

    let mut conns = JoinSet::new();
    let (mut approver_lines, _aw) = watch_app(&approver, &mut conns).await;

    // 1. Live P2P remote `Deny` (WITHOUT Touch ID enrolled on approver!) settles
    // promptly (< 2s) despite origin's hung HTTP mailbox, and starts 60s cooldown!
    let o1 = origin.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(
            &o1,
            broker_ask(
                "deadbolt://resilience/Resilience Key/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });

    let remote_prompt = next_ask(&mut approver_lines).await;
    assert_eq!(remote_prompt.service, "Resilience Key");
    assert_eq!(remote_prompt.fields, vec!["credential".to_string()]);

    let deny_res = send_cmd(
        &approver,
        Command::AskDecide {
            id: remote_prompt.id,
            decision: AskDecision::Deny,
            chosen: vec![],
        },
    )
    .await;
    assert!(matches!(deny_res, Message::Ok { reply: Reply::Done }));

    let origin_reply = tokio::time::timeout(Duration::from_secs(2), ask_task)
        .await
        .expect("stalled mailbox must not delay live P2P Deny")
        .unwrap();
    assert!(matches!(
        origin_reply,
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));

    // Cooldown enforced immediately on origin:
    let cooled = send_cmd(
        &origin,
        broker_ask(
            "deadbolt://resilience/Resilience Key/credential",
            "api.openai.com/v1",
        ),
    )
    .await;
    assert!(matches!(
        cooled,
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));

    // 2. Daemon-owned expiry timer clears an unanswered 1-second incoming remote ask!
    let short_signed = origin
        .with(|s| {
            let kem = v2::KemSecret::generate()?;
            let now_ms = s.wall_clock().as_millis() as u64;
            let issued = now_ms / 1000;
            Ok::<_, anyhow::Error>(
                ApprovalRequest {
                    version: VERSION,
                    req_id: new_request_id(now_ms)?,
                    vault_hint: Some(vault),
                    specs: vec![AskTargetSpec::Exact {
                        vault: Some("resilience".into()),
                        item: "Resilience Key".into(),
                        field: "credential".into(),
                    }],
                    destination: "api.anthropic.com/v1".into(),
                    carried: "Bearer header".into(),
                    command: "curl".into(),
                    caller: "agent".into(),
                    purpose: "".into(),
                    origin_device: s.id,
                    req_kem_pk: *kem.public_key().as_bytes(),
                    issued_unix: issued,
                    expires_unix: issued + 1,
                }
                .sign(s.keys().sign_key())?,
            )
        })
        .unwrap();
    approver.on_incoming_request(short_signed, None).await;
    let expiring_prompt = next_ask(&mut approver_lines).await;
    assert!(approver.ask.has_active());
    let expired_id = next_ask_gone(&mut approver_lines).await;
    assert_eq!(expired_id, expiring_prompt.id);
    assert!(!approver.ask.has_active());

    origin.lock().await;
    approver.lock().await;
}
