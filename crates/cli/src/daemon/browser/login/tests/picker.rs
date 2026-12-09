use super::*;

/// Multiple matching logins present a selectable picker on Deadbolt's card
/// (never refusing with `ambiguous_login`), validate the app's `ChosenTarget`
/// against the offered candidates, disambiguate duplicate titles by username /
/// vault / short id, enforce fresh Touch ID (starting the 60s cooldown on Touch ID
/// refusal), refuse `no_login` or `locked` if the picked item is deleted or the
/// vault locks before `Go`, and never leak titles, usernames, vaults, or which
/// login was picked to the caller.
#[tokio::test]
async fn multiple_logins_offer_picker_card_validate_choice_and_leak_nothing() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    let long_title = "A".repeat(78);
    d.with(|s| {
        s.create_vault("work")?;
        let add = |s: &mut super::super::super::super::session::Session,
                   vault: &str,
                   title: &str,
                   user: &str,
                   pw: &str| {
            super::super::super::super::items::create(
                s,
                Some(vault),
                "login",
                Some(title.into()),
                vec![
                    crate::protocol::FieldInput {
                        name: "url".into(),
                        kind: None,
                        value: format!("{ORIGIN}/login"),
                    },
                    crate::protocol::FieldInput {
                        name: "username".into(),
                        kind: None,
                        value: user.into(),
                    },
                    crate::protocol::FieldInput {
                        name: "password".into(),
                        kind: None,
                        value: pw.into(),
                    },
                ],
            )
        };
        add(
            s,
            "personal",
            "Apple ID",
            "sam@personal.test",
            "pw-personal",
        )?;
        add(s, "work", "Apple ID", "sam@work.test", "pw-work")?;
        // Duplicate 78-char titles in `work` gain a `#<6-hex>` suffix capped at <= 80 chars.
        add(s, "work", &long_title, "ops@work.test", "pw-ops-1")?;
        add(s, "work", &long_title, "ops@work.test", "pw-ops-2")
    })
    .unwrap();

    let calls = touch_id(&f);
    let profile = secret(11);
    {
        let (conv, _closed) = conversation();
        d.browser_enroll(&host(), &conv, Some(&profile))
            .await
            .unwrap();
    }
    let before_touches = calls.load(std::sync::atomic::Ordering::SeqCst);
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    let fill = tokio::spawn({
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
                "upload TestFlight build",
                false,
                false,
            )
            .await
        }
    });
    let BrowserLogin::Preflight { request, conn, .. } = next_login(&sub).await else {
        panic!("expected preflight");
    };
    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Candidates {
            conn,
            candidates: vec![tab(12, "doc-multi", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();

    let card = next_card(&app).await;
    let confirm = card.confirm.as_ref().expect("confirm card");
    assert_eq!(confirm.title, "Sign in to acme.test");
    assert_eq!(confirm.allow, "Sign in");
    assert!(card.items.is_empty(), "picker replaces single-item row");
    assert_eq!(card.candidates.len(), 4);
    assert!(
        card.candidates.iter().any(|c| {
            c.title == "Apple ID" && c.detail == "sam@personal.test" && c.vault_name == "personal"
        }),
        "{:?}",
        card.candidates
    );
    let work_idx = card
        .candidates
        .iter()
        .position(|c| {
            c.title == "Apple ID" && c.detail == "sam@work.test" && c.vault_name == "work"
        })
        .expect("work Apple ID candidate");
    let ops_titles: Vec<&str> = card
        .candidates
        .iter()
        .filter(|c| c.detail == "ops@work.test")
        .map(|c| c.title.as_str())
        .collect();
    assert_eq!(ops_titles.len(), 2);
    assert_ne!(
        ops_titles[0], ops_titles[1],
        "colliding duplicate items gain distinct short-id tags: {ops_titles:?}"
    );
    for t in &ops_titles {
        assert!(
            t.chars().count() <= 80,
            "tagged duplicate title must fit 80-char UI cap without cutting the tag: {} chars ({t})",
            t.chars().count()
        );
    }

    // Allowing without selecting a candidate or with an unoffered target is rejected.
    let mut app_caller = CallerInfo::unverified("Deadbolt");
    app_caller.class = CallerClass::App;
    {
        let (conv, _closed) = conversation();
        assert!(
            d.ask_decide(
                &app_caller,
                &conv,
                &card.id,
                AskDecision::AllowOnce,
                Vec::new()
            )
            .await
            .is_err()
        );
        assert!(
            d.ask_decide(
                &app_caller,
                &conv,
                &card.id,
                AskDecision::AllowOnce,
                vec![ChosenTarget {
                    vault: card.candidates[0].target.vault.clone(),
                    item_id: "00000000000000000000000000000000".into(),
                    field: "sign-in".into(),
                }],
            )
            .await
            .is_err()
        );
    }

    // Pick the `work` login (`sam@work.test`); Touch ID must run once after the pick.
    let picked = card.candidates[work_idx].target.clone();
    let expected_ref = format!("{}:{}", picked.vault, picked.item_id);
    {
        let (conv, _closed) = conversation();
        d.ask_decide(
            &app_caller,
            &conv,
            &card.id,
            AskDecision::AllowOnce,
            vec![picked],
        )
        .await
        .unwrap();
    }

    let BrowserLogin::Go {
        request: going,
        login,
        tab: go_tab,
        document,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected go");
    };
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        before_touches + 1,
        "Touch ID ran once after picker approval"
    );
    assert_eq!(
        (going.as_str(), go_tab, document.as_str()),
        (request.as_str(), 12, "doc-multi")
    );
    assert_eq!(login, expected_ref);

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
    let wire = serde_json::to_string(&reply).unwrap();
    for secret_or_meta in [
        "Apple ID",
        &long_title,
        "sam@personal.test",
        "sam@work.test",
        "ops@work.test",
        "pw-personal",
        "pw-work",
        "personal",
        "work",
        &expected_ref,
    ] {
        assert!(
            !wire.contains(secret_or_meta),
            "caller reply leaked {secret_or_meta}: {wire}"
        );
    }
    assert_eq!(fill_status(reply).state, FillState::SignedIn);

    // Deleting the picked login while the picker card is open refuses with `no_login`
    // (never sending `BrowserLogin::Go`).
    let deleted_fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                Some("ops"),
                "ops sign-in",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let BrowserLogin::Preflight {
        request: req_del,
        conn: conn_del,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight");
    };
    d.browser_login_report(
        Some(&profile),
        &req_del,
        LoginReport::Candidates {
            conn: conn_del,
            candidates: vec![tab(12, "doc-del", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card_del = next_card(&app).await;
    assert_eq!(card_del.candidates.len(), 2);
    let victim = card_del.candidates[0].target.clone();
    d.with(|s| {
        super::super::super::super::items::remove(
            s,
            Some(&victim.vault),
            std::slice::from_ref(&victim.item_id),
        )?;
        Ok(())
    })
    .unwrap();
    {
        let (conv, _closed) = conversation();
        d.ask_decide(
            &app_caller,
            &conv,
            &card_del.id,
            AskDecision::AllowOnce,
            vec![victim],
        )
        .await
        .unwrap();
    }
    assert_eq!(
        deleted_fill.await.unwrap().unwrap().reason,
        Some(FillReason::NoLogin)
    );

    // Locking Deadbolt while a multi-login picker card is open settles as `locked`
    // (never `denied`), and Denying a picker card starts the 60s origin cooldown.
    let lock_fill = tokio::spawn({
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
                "lock mid-picker",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let BrowserLogin::Preflight {
        request: req_lock,
        conn: conn_lock,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight");
    };
    d.browser_login_report(
        Some(&profile),
        &req_lock,
        LoginReport::Candidates {
            conn: conn_lock,
            candidates: vec![tab(12, "doc-lock", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let _card_lock = next_card(&app).await;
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
        d.clone().dispatch(Command::Lock, &ctx).await.unwrap();
    }
    assert_eq!(
        lock_fill.await.unwrap().unwrap().reason,
        Some(FillReason::Locked)
    );
}

/// Denying a multi-login picker card refuses with `denied` and cools the origin
/// down for 60 seconds; exceeding `MAX_LOGIN_CANDIDATES` refuses with
/// `ambiguous_login` instead of silently dropping saved logins.
#[tokio::test]
async fn picker_denial_starts_cooldown_and_over_cap_refuses_ambiguous_login() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    save_login(&f, "first").await;
    save_login(&f, "second").await;
    let profile = enrolled(&f, 14).await;
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    let denied = tokio::spawn({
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
                "deny picker",
                false,
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let BrowserLogin::Preflight { request, conn, .. } = next_login(&sub).await else {
        panic!("expected preflight");
    };
    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Candidates {
            conn,
            candidates: vec![tab(1, "doc-1", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card = next_card(&app).await;
    assert_eq!(card.candidates.len(), 2);
    decide(&d, &card, AskDecision::Deny).await;
    assert_eq!(
        denied.await.unwrap().unwrap().reason,
        Some(FillReason::Denied)
    );

    let (conv, _closed) = conversation();
    let cooled = fill_status(
        d.browser_fill(
            &agent(),
            &conv,
            ORIGIN,
            None,
            None,
            None,
            "retry in cooldown",
            false,
            false,
        )
        .await
        .unwrap(),
    );
    assert_eq!(cooled.reason, Some(FillReason::Denied));

    // > MAX_LOGIN_CANDIDATES (64) on another origin refuses explicitly with `ambiguous_login`
    // rather than silently hiding a 65th login.
    let other_origin = "https://crowd.test";
    for idx in 0..=super::super::MAX_LOGIN_CANDIDATES {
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
                    origin: other_origin.into(),
                    login: None,
                    title: format!("acct-{idx}"),
                    url: format!("{other_origin}/login"),
                    username: format!("user-{idx}@crowd.test"),
                    password: PagePassword::Typed(Secret::new("pw-crowd")),
                },
                &ctx,
            )
            .await
            .unwrap();
    }
    let (conv, _closed) = conversation();
    let over_cap = fill_status(
        d.browser_fill(
            &agent(),
            &conv,
            other_origin,
            None,
            None,
            None,
            "too many accounts",
            false,
            false,
        )
        .await
        .unwrap(),
    );
    assert_eq!(over_cap.reason, Some(FillReason::AmbiguousLogin));
}
