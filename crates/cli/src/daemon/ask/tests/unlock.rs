use super::*;

fn fuzzy_ask(query: &str, vault: Option<&str>, destination: &str) -> Command {
    let host = deadbolt_core::approve::parse_destination(destination)
        .unwrap()
        .host;
    Command::Ask {
        broker: AskBroker {
            refs: Vec::new(),
            matches: vec![crate::protocol::AskTargetSpec::Fuzzy {
                query: query.into(),
                destination_host: host,
                kind_hint: None,
                field_hint: None,
            }],
            vault: vault.map(str::to_owned),
            destination: destination.into(),
            carried: "Bearer header".into(),
            command: "curl https://api.openai.com/v1/models".into(),
        },
        purpose: "verify api access".into(),
        no_ui: false,
    }
}

/// Fuzzy `deadbolt ask --match` while locked prompts `ask-locked` with zero
/// vault metadata, fails fast with `ErrorCode::Locked` when headless or when
/// `screen_locked == true`, enforces the 60-second denial cooldown when denied
/// while locked, and upon unlock ranks candidates and delivers the chosen secret.
#[tokio::test]
async fn fuzzy_ask_while_locked_prompts_unlock_replans_candidates_and_enforces_guards() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "work", "OpenAI Production", "sk-fuzzy-unlocked").await;
    daemon.lock().await;

    // 1. Headless (no app watcher): exact and fuzzy asks fail fast with `ErrorCode::Locked`.
    assert!(matches!(
        send_cmd(
            &daemon,
            broker_ask(
                "deadbolt://work/OpenAI Production/credential",
                "api.openai.com/v1"
            )
        )
        .await,
        Message::Error {
            code: ErrorCode::Locked,
            ..
        }
    ));
    assert!(matches!(
        send_cmd(
            &daemon,
            fuzzy_ask("OpenAI", Some("work"), "api.openai.com/v1")
        )
        .await,
        Message::Error {
            code: ErrorCode::Locked,
            ..
        }
    ));

    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    // 2. OS screen locked: fails fast with `ErrorCode::Locked` even with an app watcher attached.
    daemon
        .screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(matches!(
        send_cmd(
            &daemon,
            fuzzy_ask("OpenAI", Some("work"), "api.openai.com/v1")
        )
        .await,
        Message::Error {
            code: ErrorCode::Locked,
            ..
        }
    ));
    daemon
        .screen_locked
        .store(false, std::sync::atomic::Ordering::Release);

    // 3. Locked fuzzy ask -> `ask-locked` card (zero vault titles/names) -> unlock -> candidate picker -> approve.
    let d1 = daemon.clone();
    let ask_task = tokio::spawn(async move {
        send_cmd(&d1, fuzzy_ask("OpenAI", Some("work"), "api.openai.com/v1")).await
    });
    let locked_prompt = next_ask(&mut app_lines).await;
    let locked_wire = serde_json::to_string(&locked_prompt).unwrap();
    assert!(!locked_wire.contains("OpenAI Production"));
    assert!(!locked_wire.contains("work"));
    assert!(locked_prompt.candidates.is_empty());
    assert!(locked_prompt.vault.is_empty());

    daemon
        .unlock(Zeroizing::new("pass".into()), None)
        .await
        .unwrap();
    let unlocked_prompt = next_ask(&mut app_lines).await;
    assert_eq!(unlocked_prompt.id, locked_prompt.id);
    assert_eq!(unlocked_prompt.candidates.len(), 1);
    assert_eq!(unlocked_prompt.candidates[0].title, "OpenAI Production");
    assert_eq!(unlocked_prompt.candidates[0].vault_name, "work");

    send_cmd(
        &daemon,
        Command::AskDecide {
            id: unlocked_prompt.id.clone(),
            decision: AskDecision::AllowOnce,
            chosen: vec![unlocked_prompt.candidates[0].target.clone()],
        },
    )
    .await;
    let _ = next_ask_gone(&mut app_lines).await;
    let Message::Ok {
        reply: Reply::Asked { secrets, .. },
    } = ask_task.await.unwrap()
    else {
        panic!("expected Reply::Asked after unlock + candidate pick");
    };
    assert_eq!(secrets[0].value.expose(), "sk-fuzzy-unlocked");

    // 4. Denying a locked fuzzy ask records the 60s denial cooldown.
    daemon.lock().await;
    let d2 = daemon.clone();
    let deny_task = tokio::spawn(async move {
        send_cmd(&d2, fuzzy_ask("OpenAI", None, "api.anthropic.com/v1")).await
    });
    let deny_prompt = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            id: deny_prompt.id,
            decision: AskDecision::Deny,
            chosen: Vec::new(),
        },
    )
    .await;
    let _ = next_ask_gone(&mut app_lines).await;
    assert!(matches!(
        deny_task.await.unwrap(),
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
    assert!(matches!(
        send_cmd(&daemon, fuzzy_ask("OpenAI", None, "api.anthropic.com/v1")).await,
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
}
