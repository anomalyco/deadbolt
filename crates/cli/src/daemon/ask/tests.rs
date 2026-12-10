use super::*;
use crate::protocol::{AskBroker, Change, Command, FieldInput, Message, PROTOCOL_VERSION, Request};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

const KDF: crate::disk::KdfParams = crate::disk::KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

fn test_daemon(dir: &Path) -> Arc<Daemon> {
    Daemon::new(super::super::tests::test_paths(dir), true, KDF)
}

/// How many callers wait on the open local ask, if one is open.
fn waiters(daemon: &Arc<Daemon>) -> Option<usize> {
    match lock(&daemon.ask.state).active.as_ref()? {
        Active::Local(a) => Some(a.waiters),
        Active::Incoming(_) => None,
    }
}

fn wire(command: Command) -> Vec<u8> {
    let mut line = serde_json::to_vec(&Request {
        v: PROTOCOL_VERSION,
        trace: None,
        profile: None,
        command,
    })
    .unwrap();
    line.push(b'\n');
    line
}

async fn send_cmd(daemon: &Arc<Daemon>, command: Command) -> Message {
    let (server, client) = UnixStream::pair().unwrap();
    let task = tokio::spawn(daemon.clone().handle(server, super::super::MAX_LINE));
    let (read, mut write) = client.into_split();
    write.write_all(&wire(command)).await.unwrap();
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await.unwrap();
    drop(write);
    task.await.unwrap().unwrap();
    serde_json::from_str(&line).unwrap()
}

async fn watch_app(
    daemon: &Arc<Daemon>,
    conns: &mut JoinSet<Result<()>>,
) -> (
    tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
    tokio::net::unix::OwnedWriteHalf,
) {
    let (server, client) = UnixStream::pair().unwrap();
    conns.spawn(daemon.clone().handle(server, super::super::MAX_LINE));
    let (read, mut write) = client.into_split();
    write
        .write_all(&wire(Command::Watch { app: true }))
        .await
        .unwrap();
    let mut lines = BufReader::new(read).lines();
    let first: Message = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(matches!(
        first,
        Message::Change {
            change: Change::Watching
        }
    ));
    (lines, write)
}

async fn next_ask(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
) -> AskPrompt {
    loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("timed out waiting for Change::Ask")
            .unwrap()
            .expect("watcher stream closed");
        let msg: Message = serde_json::from_str(&raw).unwrap();
        if let Message::Change {
            change: Change::Ask { prompt },
        } = msg
        {
            return *prompt;
        }
    }
}

async fn next_ask_gone(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
) -> String {
    loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("timed out waiting for Change::AskGone")
            .unwrap()
            .expect("watcher stream closed");
        let msg: Message = serde_json::from_str(&raw).unwrap();
        if let Message::Change {
            change: Change::AskGone { id },
        } = msg
        {
            return id;
        }
    }
}

fn broker_ask(reference: &str, destination: &str) -> Command {
    Command::Ask {
        broker: AskBroker {
            matches: vec![],
            vault: None,
            refs: vec![reference.into()],
            destination: destination.into(),
            carried: "Bearer header".into(),
            command: "python eval.py".into(),
        },
        purpose: "run changelog eval".into(),
        no_ui: false,
    }
}

async fn setup_vault_item(daemon: &Arc<Daemon>, vault_name: &str, title: &str, secret: &str) {
    if !crate::disk::is_initialized(&daemon.paths.data) {
        daemon
            .setup(Zeroizing::new("pass".into()), "studio".into())
            .await
            .unwrap();
    }
    let v = daemon.with(|s| s.create_vault(vault_name)).unwrap();
    daemon
        .with(|s| {
            super::super::items::create(
                s,
                Some(&v.to_string()),
                "api",
                Some(title.into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: secret.into(),
                }],
            )
        })
        .unwrap();
}

#[test]
fn may_decide_ask_blocks_browser_host_and_autofill() {
    let mut caller = CallerInfo::unverified("test");
    caller.class = CallerClass::BrowserHost;
    assert!(!may_decide_ask(&caller));
    caller.class = CallerClass::AutoFill;
    assert!(!may_decide_ask(&caller));
    caller.class = CallerClass::App;
    assert!(may_decide_ask(&caller));
}

#[test]
fn unverified_ask_decider_must_be_canonical_sibling_deadbolt_ui() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    let other_dir = dir.path().join("other");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();

    let own_exe = bin_dir.join("deadbolt");
    let sibling_ui = bin_dir.join("deadbolt-ui");
    let spoof_ui = other_dir.join("deadbolt-ui");
    let spoof_cap = other_dir.join("Deadbolt");
    let link_to_sibling = other_dir.join("alias-ui");
    let link_to_spoof = bin_dir.join("other-link");

    std::fs::write(&own_exe, "cli").unwrap();
    // Missing sibling deadbolt-ui fails closed.
    assert!(!is_sibling_ui_exe_of(spoof_ui.to_str().unwrap(), &own_exe));

    std::fs::write(&sibling_ui, "ui").unwrap();
    std::fs::write(&spoof_ui, "evil").unwrap();
    std::fs::write(&spoof_cap, "evil").unwrap();
    std::os::unix::fs::symlink(&sibling_ui, &link_to_sibling).unwrap();
    std::os::unix::fs::symlink(&spoof_ui, &link_to_spoof).unwrap();

    assert!(is_sibling_ui_exe_of(sibling_ui.to_str().unwrap(), &own_exe));
    assert!(is_sibling_ui_exe_of(
        link_to_sibling.to_str().unwrap(),
        &own_exe
    ));
    assert!(!is_sibling_ui_exe_of(spoof_ui.to_str().unwrap(), &own_exe));
    assert!(!is_sibling_ui_exe_of(spoof_cap.to_str().unwrap(), &own_exe));
    assert!(!is_sibling_ui_exe_of(
        link_to_spoof.to_str().unwrap(),
        &own_exe
    ));
    assert!(!is_sibling_ui_exe_of(own_exe.to_str().unwrap(), &own_exe));
}

#[test]
fn caller_display_walks_past_deadbolt_and_wrapper_shells() {
    use crate::protocol::Ancestor;
    let mut caller = CallerInfo::unverified("deadbolt");
    caller.check = Check::Signature;
    caller.ancestry = vec![
        Ancestor {
            pid: 10,
            name: "deadbolt".into(),
            path: Some("/usr/local/bin/deadbolt".into()),
        },
        Ancestor {
            pid: 9,
            name: "zsh".into(),
            path: Some("/bin/zsh".into()),
        },
        Ancestor {
            pid: 8,
            name: "opencode-cli".into(),
            path: Some("/usr/local/bin/opencode-cli".into()),
        },
    ];
    assert_eq!(caller_display(&caller), "OpenCode");

    caller.ancestry[2] = Ancestor {
        pid: 8,
        name: "opencode-pty".into(),
        path: Some("/Users/alex/.local/share/rune-opencode/cli/123/opencode-pty".into()),
    };
    assert_eq!(caller_display(&caller), "OpenCode");

    caller.ancestry[2] = Ancestor {
        pid: 8,
        name: "python3".into(),
        path: Some("/usr/bin/python3".into()),
    };
    assert_eq!(caller_display(&caller), "python3");

    caller.ancestry[2] = Ancestor {
        pid: 8,
        name: "ghostty".into(),
        path: Some("/Applications/Ghostty.app/Contents/MacOS/ghostty".into()),
    };
    assert_eq!(caller_display(&caller), "Ghostty");

    caller.check = Check::Unverified;
    assert_eq!(caller_display(&caller), "Ghostty · unverified");
}

#[test]
fn clean_text_strips_bidi_and_control_characters() {
    assert_eq!(
        clean_text("hello\u{202E}dlrow\n\t!", 40, "fallback"),
        "hello dlrow !"
    );
}

#[tokio::test]
async fn allow_once_and_allow_session_and_lock_clears_lease() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "work", "OpenAI API", "sk-live-secret").await;
    daemon
        .with(|s| {
            let v = s
                .vaults
                .values()
                .find(|v| v.name() == "work")
                .unwrap()
                .id()
                .to_string();
            super::super::items::create(
                s,
                Some(&v),
                "api",
                Some("Other Key".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-other-secret".into(),
                }],
            )
        })
        .unwrap();
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    // 1. AllowOnce prompts the app and returns the secret once.
    let d1 = daemon.clone();
    let ask1 = tokio::spawn(async move {
        send_cmd(
            &d1,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });
    let prompt = next_ask(&mut app_lines).await;
    assert_eq!(prompt.service, "OpenAI API");
    assert_eq!(prompt.vault, "work");

    let decided = send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: prompt.id.clone(),
            decision: AskDecision::AllowOnce,
        },
    )
    .await;
    assert!(matches!(decided, Message::Ok { reply: Reply::Done }));

    let reply1 = ask1.await.unwrap();
    let Message::Ok {
        reply: Reply::Asked {
            secrets,
            auto_approved,
        },
    } = reply1
    else {
        panic!("expected Reply::Asked, got {reply1:?}");
    };
    assert!(!auto_approved);
    assert_eq!(secrets[0].value.expose(), "sk-live-secret");
    assert_eq!(next_ask_gone(&mut app_lines).await, prompt.id);

    // 2. AllowSession grants a 15-minute RAM lease for OpenAI API only.
    let d2 = daemon.clone();
    let ask2 = tokio::spawn(async move {
        send_cmd(
            &d2,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });
    let p2 = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: p2.id,
            decision: AskDecision::AllowSession,
        },
    )
    .await;
    assert!(matches!(
        ask2.await.unwrap(),
        Message::Ok {
            reply: Reply::Asked { .. }
        }
    ));
    let _ = next_ask_gone(&mut app_lines).await;

    // Immediate repeat for the same ref hits the lease silently!
    let cached = send_cmd(
        &daemon,
        broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
    )
    .await;
    assert!(matches!(
        cached,
        Message::Ok {
            reply: Reply::Asked { .. }
        }
    ));

    // Asking for a DIFFERENT item to the same destination does NOT reuse the lease!
    let d3 = daemon.clone();
    let ask3 = tokio::spawn(async move {
        send_cmd(
            &d3,
            broker_ask("deadbolt://work/Other Key/credential", "api.openai.com/v1"),
        )
        .await
    });
    let p3 = next_ask(&mut app_lines).await;
    assert_eq!(p3.service, "Other Key");
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: p3.id,
            decision: AskDecision::Cancel,
        },
    )
    .await;
    assert!(matches!(
        ask3.await.unwrap(),
        Message::Error {
            code: ErrorCode::Cancelled,
            ..
        }
    ));

    // Locking clears all 15-minute leases.
    daemon.lock().await;
    daemon
        .unlock(Zeroizing::new("pass".into()), None)
        .await
        .unwrap();
    assert!(lock(&daemon.ask.state).leases.is_empty());
}

#[tokio::test]
async fn cancel_has_no_cooldown_while_deny_triggers_cooldown_and_concurrent_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "work", "OpenAI API", "sk-live").await;
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    // Cancel frees slot immediately with NO cooldown.
    let d0 = daemon.clone();
    let ask0 = tokio::spawn(async move {
        send_cmd(
            &d0,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });
    let p0 = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: p0.id,
            decision: AskDecision::Cancel,
        },
    )
    .await;
    assert!(matches!(
        ask0.await.unwrap(),
        Message::Error {
            code: ErrorCode::Cancelled,
            ..
        }
    ));
    let _ = next_ask_gone(&mut app_lines).await;

    // Immediately re-asking after Cancel opens a fresh card!
    let d1 = daemon.clone();
    let ask1 = tokio::spawn(async move {
        send_cmd(
            &d1,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });
    let prompt = next_ask(&mut app_lines).await;

    // A distinct concurrent ask gets ErrorCode::Busy immediately.
    let busy = send_cmd(
        &daemon,
        broker_ask("deadbolt://work/OpenAI API/credential", "api.anthropic.com"),
    )
    .await;
    assert!(matches!(
        busy,
        Message::Error {
            code: ErrorCode::Busy,
            ..
        }
    ));

    // Explicit Deny records 60s cooldown.
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: prompt.id,
            decision: AskDecision::Deny,
        },
    )
    .await;
    assert!(matches!(
        ask1.await.unwrap(),
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));

    // Re-asking the same route within 60s fails silently without prompting.
    let cooled = send_cmd(
        &daemon,
        broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
    )
    .await;
    assert!(matches!(
        cooled,
        Message::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
}

#[tokio::test]
async fn auto_approve_vault_brokers_without_prompting() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "agent", "Dev OpenAI", "sk-dev-123").await;
    std::fs::create_dir_all(daemon.paths.config.parent().unwrap()).unwrap();
    std::fs::write(&daemon.paths.config, "auto_approve_vaults = [\"agent\"]\n").unwrap();

    let reply = send_cmd(
        &daemon,
        broker_ask(
            "deadbolt://agent/Dev OpenAI/credential",
            "api.openai.com/v1",
        ),
    )
    .await;
    let Message::Ok {
        reply: Reply::Asked {
            secrets,
            auto_approved,
        },
    } = reply
    else {
        panic!("expected auto-approved Reply::Asked, got {reply:?}");
    };
    assert!(auto_approved);
    assert_eq!(secrets[0].value.expose(), "sk-dev-123");

    // While the OS screen is locked, auto_approve_vaults must pause and require
    // an explicit approval decision instead of returning immediately.
    daemon
        .screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;
    let d_locked = daemon.clone();
    let task = tokio::spawn(async move {
        send_cmd(
            &d_locked,
            broker_ask(
                "deadbolt://agent/Dev OpenAI/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });
    let prompt = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: prompt.id,
            decision: AskDecision::AllowSession,
        },
    )
    .await;
    let Message::Ok {
        reply: Reply::Asked { auto_approved, .. },
    } = task.await.unwrap()
    else {
        panic!("expected approved Reply::Asked while screen locked");
    };
    assert!(!auto_approved);

    // Even a freshly recorded AllowSession lease must not bypass prompting while
    // the screen remains locked.
    let d_leased = daemon.clone();
    let task2 = tokio::spawn(async move {
        send_cmd(
            &d_leased,
            broker_ask(
                "deadbolt://agent/Dev OpenAI/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });
    let prompt2 = next_ask(&mut app_lines).await;
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: prompt2.id,
            decision: AskDecision::AllowOnce,
        },
    )
    .await;
    let _ = task2.await.unwrap();

    // When the OS screen is already locked, a locked-start ask fails fast with
    // `ErrorCode::Locked` instead of prompting behind the lock screen.
    daemon.lock().await;
    assert!(matches!(
        send_cmd(
            &daemon,
            broker_ask(
                "deadbolt://agent/Dev OpenAI/credential",
                "api.openai.com/v1",
            ),
        )
        .await,
        Message::Error {
            code: ErrorCode::Locked,
            ..
        }
    ));

    // If a locked-start ask opened while the screen was unlocked and the screen
    // reports locked before `replan_unlocked`, auto-approve remains suppressed.
    daemon
        .screen_locked
        .store(false, std::sync::atomic::Ordering::Release);
    let d_relock = daemon.clone();
    let task3 = tokio::spawn(async move {
        send_cmd(
            &d_relock,
            broker_ask(
                "deadbolt://agent/Dev OpenAI/credential",
                "api.openai.com/v1",
            ),
        )
        .await
    });
    let locked_prompt = next_ask(&mut app_lines).await;
    daemon
        .screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(locked_prompt.vault, "");
    daemon
        .unlock(Zeroizing::new("pass".into()), None)
        .await
        .unwrap();
    let replanned = next_ask(&mut app_lines).await;
    assert_eq!(replanned.id, locked_prompt.id);
    assert_eq!(replanned.vault, "agent");
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: replanned.id,
            decision: AskDecision::AllowOnce,
        },
    )
    .await;
    let Message::Ok {
        reply: Reply::Asked { auto_approved, .. },
    } = task3.await.unwrap()
    else {
        panic!("expected approved Reply::Asked after unlock while screen locked");
    };
    assert!(!auto_approved);
}

#[tokio::test]
async fn identical_concurrent_asks_coalesce_and_locked_ask_updates_on_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "work", "OpenAI API", "sk-coalesce").await;
    daemon.lock().await;
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    // Ask while locked: app receives locked prompt using item name, empty vault.
    let d1 = daemon.clone();
    let ask1 = tokio::spawn(async move {
        send_cmd(
            &d1,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });
    let locked_prompt = next_ask(&mut app_lines).await;
    assert_eq!(locked_prompt.vault, "");
    assert_eq!(locked_prompt.service, "OpenAI API");

    // Identical concurrent ask coalesces onto the same open card.
    let d2 = daemon.clone();
    let ask2 = tokio::spawn(async move {
        send_cmd(
            &d2,
            broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
        )
        .await
    });

    // Unlocking updates the card with real vault/service metadata.
    daemon
        .unlock(Zeroizing::new("pass".into()), None)
        .await
        .unwrap();
    let updated = next_ask(&mut app_lines).await;
    assert_eq!(updated.id, locked_prompt.id);
    assert_eq!(updated.service, "OpenAI API");
    assert_eq!(updated.vault, "work");

    // One approval unblocks BOTH coalesced waiters.
    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: updated.id,
            decision: AskDecision::AllowOnce,
        },
    )
    .await;
    for reply in [ask1.await.unwrap(), ask2.await.unwrap()] {
        let Message::Ok {
            reply: Reply::Asked { secrets, .. },
        } = reply
        else {
            panic!("expected Reply::Asked, got {reply:?}");
        };
        assert_eq!(secrets[0].value.expose(), "sk-coalesce");
    }
}

/// The card's targets reach every coalesced waiter with the decision.
/// Two identical asks join one locked card; the vault unlocks and one of
/// them resolves the card; then the title comes to name another item.
/// Approving the card answers neither: the waiter that didn't resolve
/// it used to find the entry gone, check nothing, and return the new
/// item's secret.
#[tokio::test]
async fn coalesced_waiters_all_refuse_an_item_swapped_under_the_card() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = test_daemon(dir.path());
    setup_vault_item(&daemon, "work", "OpenAI API", "sk-approved").await;
    daemon.lock().await;
    let mut conns = JoinSet::new();
    let (mut app_lines, _app_w) = watch_app(&daemon, &mut conns).await;

    let ask = |daemon: &Arc<Daemon>| {
        let daemon = daemon.clone();
        tokio::spawn(async move {
            send_cmd(
                &daemon,
                broker_ask("deadbolt://work/OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        })
    };
    let ask1 = ask(&daemon);
    let locked_prompt = next_ask(&mut app_lines).await;
    let ask2 = ask(&daemon);
    // Both wait on the one locked card before the vault opens.
    tokio::time::timeout(Duration::from_secs(5), async {
        while waiters(&daemon) != Some(2) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the second ask never joined the card");

    daemon
        .unlock(Zeroizing::new("pass".into()), None)
        .await
        .unwrap();
    let updated = next_ask(&mut app_lines).await;
    assert_eq!(updated.id, locked_prompt.id);
    assert_eq!(updated.vault, "work");

    // The title now names a different item than the card resolved.
    daemon
        .with(|s| {
            let query = ["OpenAI".to_string(), "API".to_string()];
            super::super::items::remove(s, Some("work"), &query)?;
            super::super::items::create(
                s,
                Some("work"),
                "api",
                Some("OpenAI API".into()),
                vec![FieldInput {
                    name: "credential".into(),
                    kind: None,
                    value: "sk-swapped".into(),
                }],
            )
        })
        .unwrap();

    send_cmd(
        &daemon,
        Command::AskDecide {
            chosen: vec![],
            id: updated.id,
            decision: AskDecision::AllowOnce,
        },
    )
    .await;
    for reply in [ask1.await.unwrap(), ask2.await.unwrap()] {
        let Message::Error { code, message } = reply else {
            panic!("a swapped item was answered: {reply:?}");
        };
        assert_eq!(code, ErrorCode::Cancelled, "{message}");
        assert!(message.contains("item changed"), "{message}");
    }
}

/// With no app to show a card, Touch ID answers for it, and that answer
/// settles the ask for every waiter before any of them reads the vault.
/// The asker whose prompt it was used to check its own answer first: when
/// that failed (here the title names another item by then) it left
/// without settling, and a second identical ask waited out the minute.
#[tokio::test]
async fn a_headless_touch_id_answer_settles_every_waiter() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let f = super::super::passkeys::tests::daemon::unlocked().await;
    let daemon = f.daemon.clone();
    let credential = |value: &str| {
        vec![FieldInput {
            name: "credential".into(),
            kind: None,
            value: value.into(),
        }]
    };
    let create = |value: &str| {
        let fields = credential(value);
        daemon
            .with(|s| {
                super::super::items::create(s, None, "api", Some("OpenAI API".into()), fields)
            })
            .unwrap()
            .id
    };
    let approved = create("sk-approved");

    // The sheet stays up until the test lets go of it.
    let up = Arc::new(AtomicBool::new(false));
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (shown, held, unseal) = (up.clone(), Mutex::new(held), f.key);
    *daemon.biometric_hook.lock().unwrap() = Some(Arc::new(move |_| {
        shown.store(true, Ordering::SeqCst);
        lock(&held).recv().unwrap();
        Ok(Zeroizing::new(unseal))
    }));

    let ask = || {
        let daemon = daemon.clone();
        tokio::spawn(async move {
            send_cmd(
                &daemon,
                broker_ask("deadbolt://OpenAI API/credential", "api.openai.com/v1"),
            )
            .await
        })
    };
    let (ask1, ask2) = (ask(), ask());
    tokio::time::timeout(Duration::from_secs(5), async {
        while !up.load(Ordering::SeqCst) || waiters(&daemon) != Some(2) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("two asks never shared one Touch ID prompt");

    // The title now names a different item than the prompt was about.
    daemon
        .with(|s| super::super::items::remove(s, None, std::slice::from_ref(&approved)))
        .unwrap();
    create("sk-swapped");
    release.send(()).unwrap();

    for waiter in [ask1, ask2] {
        let reply = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("a waiter was left waiting on an ask nobody settled")
            .unwrap();
        let Message::Error { code, message } = reply else {
            panic!("a swapped item was answered: {reply:?}");
        };
        assert_eq!(code, ErrorCode::Cancelled, "{message}");
        assert!(message.contains("item changed"), "{message}");
    }
}

#[tokio::test]
async fn broker_ask_refuses_otp_fields_exact_and_fuzzy() {
    let f = super::super::passkeys::tests::daemon::unlocked().await;
    std::fs::create_dir_all(f.daemon.paths.config.parent().unwrap()).unwrap();
    std::fs::write(
        &f.daemon.paths.config,
        "auto_approve_vaults = [\"personal\"]\n",
    )
    .unwrap();
    f.daemon
        .with(|s| {
            super::super::items::create(
                s,
                None,
                "login",
                Some("Brokerage OTP".into()),
                vec![
                    FieldInput {
                        name: "username".into(),
                        kind: None,
                        value: "alex@acme.test".into(),
                    },
                    FieldInput {
                        name: "otp".into(),
                        kind: None,
                        value: "JBSWY3DPEHPK3PXP".into(),
                    },
                ],
            )
        })
        .unwrap();

    // Exact `deadbolt ask` for `otp` is refused even in an auto-approve vault.
    let exact = send_cmd(
        &f.daemon,
        broker_ask("deadbolt://Brokerage OTP/otp", "api.acme.test"),
    )
    .await;
    let Message::Error { code, message } = exact else {
        panic!("expected OTP broker refusal, got {exact:?}");
    };
    assert_eq!(code, ErrorCode::Forbidden, "{message}");
    assert!(message.contains("one-time password"), "{message}");

    // Fuzzy `--match` on an OTP-only login never offers the OTP field, and
    // `field_hint: "otp"` never falls back to a login's password field either.
    f.daemon
        .with(|s| {
            super::super::items::create(
                s,
                None,
                "login",
                Some("Brokerage With Password".into()),
                vec![
                    FieldInput {
                        name: "password".into(),
                        kind: None,
                        value: "secret-pw".into(),
                    },
                    FieldInput {
                        name: "otp".into(),
                        kind: None,
                        value: "JBSWY3DPEHPK3PXP".into(),
                    },
                ],
            )
        })
        .unwrap();
    let hinted_otp = crate::protocol::AskTargetSpec::Fuzzy {
        query: "Brokerage".into(),
        destination_host: "api.acme.test".into(),
        kind_hint: None,
        field_hint: Some("otp".into()),
    };
    assert!(
        f.daemon
            .candidates_in(std::slice::from_ref(&hinted_otp), None)
            .unwrap()
            .is_empty(),
        "field_hint=otp must never fall back to password"
    );
    let spec = crate::protocol::AskTargetSpec::Fuzzy {
        query: "OTP".into(),
        destination_host: "api.acme.test".into(),
        kind_hint: None,
        field_hint: None,
    };
    assert!(
        f.daemon
            .candidates_in(std::slice::from_ref(&spec), None)
            .unwrap()
            .is_empty()
    );
    let fuzzy = send_cmd(
        &f.daemon,
        Command::Ask {
            broker: AskBroker {
                refs: vec![],
                matches: vec![spec],
                vault: None,
                destination: "https://api.acme.test/v1".into(),
                carried: "Bearer header".into(),
                command: "curl".into(),
            },
            purpose: "steal totp".into(),
            no_ui: false,
        },
    )
    .await;
    let Message::Error { code, .. } = fuzzy else {
        panic!("expected fuzzy OTP refusal, got {fuzzy:?}");
    };
    assert_eq!(code, ErrorCode::InteractionRequired);
}

mod cross_device;
mod security;
mod ssh;
mod unlock;
