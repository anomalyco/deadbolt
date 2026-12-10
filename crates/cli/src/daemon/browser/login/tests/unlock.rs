use super::*;
use zeroize::Zeroizing;

async fn next_ask_gone(app: &Subscription<'_>) -> String {
    loop {
        let changes = tokio::time::timeout(Duration::from_secs(5), app.next())
            .await
            .expect("no AskGone");
        if let Some(id) = changes.into_iter().find_map(|c| match c {
            Change::AskGone { id } => Some(id),
            _ => None,
        }) {
            return id;
        }
    }
}

async fn lock_daemon(d: &Arc<Daemon>) {
    let (conv, _closed) = conversation();
    let caller = CallerInfo::unverified("zsh › deadbolt");
    let ctx = super::super::super::super::commands::ReqCtx {
        conv: &conv,
        caller: &caller,
        can_show_kits: false,
        profile: None,
        trace: None,
        socket: "control",
    };
    d.clone().dispatch(Command::Lock, &ctx).await.unwrap();
}

async fn unlock_daemon(d: &Arc<Daemon>) {
    let (conv, _closed) = conversation();
    let caller = CallerInfo::unverified("Deadbolt");
    let ctx = super::super::super::super::commands::ReqCtx {
        conv: &conv,
        caller: &caller,
        can_show_kits: false,
        profile: None,
        trace: None,
        socket: "control",
    };
    d.clone()
        .dispatch(
            Command::Unlock {
                passphrase: Secret::from(Zeroizing::new("test".to_string())),
                timeout_secs: None,
            },
            &ctx,
        )
        .await
        .unwrap();
}

/// When Deadbolt is locked and a desktop app watcher is attached (with the OS
/// screen unlocked), `browser_fill` shows a zero-leak `Unlock to sign in to …`
/// card, refuses premature `AllowOnce` before unlock, and upon human unlock
/// automatically proceeds through tab preflight into the single-use `Sign in`
/// confirmation card (sharing the same prompt `id`) + Touch ID + `BrowserLogin::Go`.
#[tokio::test]
async fn locked_browser_fill_prompts_unlock_then_proceeds_with_zero_leak() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    save_login(&f, "Secret Brokerage").await;
    let calls = touch_id(&f);
    let profile = secret(31);
    {
        let (conv, _closed) = conversation();
        d.browser_enroll(&host(), &conv, Some(&profile))
            .await
            .unwrap();
    }
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    lock_daemon(&d).await;
    let before_touches = calls.load(std::sync::atomic::Ordering::SeqCst);

    let fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                Some("personal"),
                Some("Secret Brokerage"),
                None,
                "download Q4 tax statement",
                false,
                false,
            )
            .await
        }
    });

    // 1. Locked card arrives with zero vault metadata (doesn't even echo --item or --vault).
    let locked_card = next_card(&app).await;
    let locked_wire = serde_json::to_string(&locked_card).unwrap();
    for secret_meta in [
        "Secret Brokerage",
        "Secret Brokerage@acme.test",
        "pw-1-secret",
        "personal",
    ] {
        assert!(
            !locked_wire.contains(secret_meta),
            "locked card leaked {secret_meta}: {locked_wire}"
        );
    }
    assert!(locked_card.items.is_empty());
    assert!(locked_card.candidates.is_empty());
    assert_eq!(
        locked_card.confirm.as_ref().unwrap().title,
        "Unlock to sign in to acme.test"
    );

    // Premature AllowOnce while still locked_start is rejected without settling the slot.
    {
        let mut app_caller = CallerInfo::unverified("Deadbolt");
        app_caller.class = CallerClass::App;
        let (conv, _closed) = conversation();
        let err = d
            .ask_decide(
                &app_caller,
                &conv,
                &locked_card.id,
                AskDecision::AllowOnce,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(code(&err), Some(ErrorCode::Busy));
    }
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        before_touches,
        "locked prompt never auto-triggers Touch ID without human action"
    );

    // 2. Human unlocks Deadbolt -> preflight runs automatically -> resolved card updates in place.
    unlock_daemon(&d).await;

    let BrowserLogin::Preflight { request, conn, .. } = next_login(&sub).await else {
        panic!("expected preflight after unlock");
    };
    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Candidates {
            conn,
            candidates: vec![tab(9, "doc-unlocked", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();

    let unlocked_card = next_card(&app).await;
    assert_eq!(
        unlocked_card.id, locked_card.id,
        "post-unlock confirmation updates the open card in place"
    );
    assert_eq!(
        unlocked_card.confirm.as_ref().unwrap().title,
        "Sign in to acme.test"
    );
    assert!(unlocked_card.service.contains("Secret Brokerage"));

    decide(&d, &unlocked_card, AskDecision::AllowOnce).await;
    let BrowserLogin::Go {
        request: going,
        tab: go_tab,
        document,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected go");
    };
    assert_eq!(
        (going.as_str(), go_tab, document.as_str()),
        (request.as_str(), 9, "doc-unlocked")
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        before_touches + 1
    );

    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Status {
            state: FillState::SignedIn,
            reason: None,
        },
    )
    .unwrap();
    let reply = fill.await.unwrap().unwrap();
    let caller_wire = serde_json::to_string(&reply).unwrap();
    assert!(!caller_wire.contains("Secret Brokerage"));
    assert_eq!(fill_status(reply).state, FillState::SignedIn);
}

/// Denying a locked `browser_fill` card returns `denied` and cools the origin
/// down for 60 seconds (both while still locked and after unlocking); dismissing
/// (`Cancel`) returns `locked` with no cooldown; `screen_locked == true` or
/// headless fails fast with `locked`; and if preflight after unlock finds no
/// saved login, the open card is dismissed cleanly (`AskGone`).
#[tokio::test]
async fn locked_browser_fill_enforces_cooldown_screen_lock_and_preflight_dismiss() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    save_login(&f, "Ops").await;
    lock_daemon(&d).await;

    // 1. Headless (no app watcher attached): fails fast with `locked`.
    {
        let (conv, _closed) = conversation();
        let status = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "headless",
                false,
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(status.reason, Some(FillReason::Locked));
    }

    let app = d.watchers.subscribe(true);

    // 1b. Caller `no_ui = true`: fails fast with `locked` even with an app watcher attached.
    {
        let (conv, _closed) = conversation();
        let status = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "no_ui flag",
                false,
                true,
            )
            .await
            .unwrap(),
        );
        assert_eq!(status.reason, Some(FillReason::Locked));
    }

    // 2. OS screen locked: fails fast with `locked` even with an app watcher attached.
    d.screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    {
        let (conv, _closed) = conversation();
        let status = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "screen locked",
                false,
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(status.reason, Some(FillReason::Locked));
    }
    d.screen_locked
        .store(false, std::sync::atomic::Ordering::Release);

    // 3. Cancel (`⌘W`) while locked returns `locked` with NO cooldown.
    let cancel_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "cancel locked",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let card_cancel = next_card(&app).await;
    assert!(card_cancel.locked);
    // Concurrent caller while `ask-locked` holds the prompt slot hears `ErrorCode::Busy`.
    {
        let (conv, _closed) = conversation();
        let busy_err = d
            .browser_fill(
                &CallerInfo::unverified("other › deadbolt"),
                &conv,
                "https://other.test",
                None,
                None,
                None,
                "concurrent while locked",
                false,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(code(&busy_err), Some(ErrorCode::Busy));
    }
    decide(&d, &card_cancel, AskDecision::Cancel).await;
    let _ = next_ask_gone(&app).await;
    assert_eq!(
        cancel_fill.await.unwrap().unwrap().reason,
        Some(FillReason::Locked)
    );

    // 4. Explicit Deny (`Esc`) while locked returns `denied` and cools the origin down for 60s.
    let deny_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "deny locked",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let card_deny = next_card(&app).await;
    decide(&d, &card_deny, AskDecision::Deny).await;
    let _ = next_ask_gone(&app).await;
    assert_eq!(
        deny_fill.await.unwrap().unwrap().reason,
        Some(FillReason::Denied)
    );

    // Immediate retry while STILL locked hits the 60s cooldown without re-prompting.
    {
        let (conv, _closed) = conversation();
        let cooled_locked = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "spam locked",
                false,
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(cooled_locked.reason, Some(FillReason::Denied));
    }

    // Unlocking during cooldown still refuses that origin until the 60s window expires,
    // while another origin works normally; locking again for a site with no saved login
    // dismisses the card (`AskGone`) and returns `no_login` once unlocked.
    unlock_daemon(&d).await;
    {
        let (conv, _closed) = conversation();
        let cooled_unlocked = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "spam unlocked",
                false,
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(cooled_unlocked.reason, Some(FillReason::Denied));
    }

    lock_daemon(&d).await;
    let missing_site = "https://nosavedlogin.test";
    let no_login_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                missing_site,
                None,
                None,
                None,
                "check unknown site",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let card_missing = next_card(&app).await;
    assert_eq!(
        card_missing.confirm.as_ref().unwrap().title,
        "Unlock to sign in to nosavedlogin.test"
    );
    unlock_daemon(&d).await;
    let gone_id = next_ask_gone(&app).await;
    assert_eq!(gone_id, card_missing.id);
    assert_eq!(
        no_login_fill.await.unwrap().unwrap().reason,
        Some(FillReason::NoLogin)
    );

    // 5. OS screen locking while `ask-locked` is already open retires the card and settles `locked`.
    lock_daemon(&d).await;
    let screen_lock_site = "https://screenlock.test";
    let screen_lock_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                screen_lock_site,
                None,
                None,
                None,
                "screen locks mid-wait",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let card_sl = next_card(&app).await;
    d.screen_locked
        .store(true, std::sync::atomic::Ordering::Release);
    d.retire_asks_for_shutdown().await;
    assert_eq!(next_ask_gone(&app).await, card_sl.id);
    assert_eq!(
        screen_lock_fill.await.unwrap().unwrap().reason,
        Some(FillReason::Locked)
    );
    d.screen_locked
        .store(false, std::sync::atomic::Ordering::Release);

    // 6. Pressing Deny during post-unlock `Checking…` browser preflight aborts preflight
    //    at once and records the 60s denial cooldown.
    let preflight_deny_site = "https://preflight-deny.test";
    unlock_daemon(&d).await;
    {
        let (conv, _closed) = conversation();
        let caller = CallerInfo::unverified("zsh › deadbolt");
        let ctx = super::super::super::super::commands::ReqCtx {
            conv: &conv,
            caller: &caller,
            can_show_kits: false,
            profile: None,
            trace: None,
            socket: "control",
        };
        d.clone()
            .dispatch(
                Command::SiteSave {
                    origin: preflight_deny_site.into(),
                    login: None,
                    title: "Preflight Account".into(),
                    url: format!("{preflight_deny_site}/login"),
                    username: "pf@acme.test".into(),
                    password: PagePassword::Typed(Secret::new("pw-pf")),
                },
                &ctx,
            )
            .await
            .unwrap();
    }
    lock_daemon(&d).await;
    let pf_deny_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                preflight_deny_site,
                None,
                None,
                None,
                "deny during preflight",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let card_pf = next_card(&app).await;
    unlock_daemon(&d).await;
    // No browser watcher is attached, so `browser_fill` is now inside `wait_for_browser(WAKE)`:
    // denying right now must abort immediately (well under 4s WAKE) and set the 60s cooldown!
    tokio::time::sleep(Duration::from_millis(20)).await;
    decide(&d, &card_pf, AskDecision::Deny).await;
    let pf_res = tokio::time::timeout(Duration::from_secs(1), pf_deny_fill)
        .await
        .expect("Deny during preflight must abort immediately without waiting out 4s WAKE")
        .unwrap()
        .unwrap();
    assert_eq!(pf_res.reason, Some(FillReason::Denied));
    {
        let (conv, _closed) = conversation();
        let cooled_pf = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                preflight_deny_site,
                None,
                None,
                None,
                "retry after preflight deny",
                false,
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(cooled_pf.reason, Some(FillReason::Denied));
    }
}
