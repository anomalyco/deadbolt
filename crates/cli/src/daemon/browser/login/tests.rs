use std::time::Duration;

use super::super::super::passkeys::tests::daemon::{Fixture, conversation, unlocked};
use super::super::super::watchers::Subscription;
use super::super::tests::{host, secret, touch_id};
use super::*;
use crate::protocol::{AskDecision, AskPrompt, CallerClass, Change, Command, PagePassword};

const ORIGIN: &str = "https://acme.test";

fn code(error: &anyhow::Error) -> Option<ErrorCode> {
    crate::client::code(error)
}

fn agent() -> CallerInfo {
    CallerInfo::unverified("claude › deadbolt")
}

fn tab(tab: i64, document: &str, state: CandidateState) -> LoginCandidate {
    LoginCandidate {
        tab,
        document: document.into(),
        state,
    }
}

async fn save_login(f: &Fixture, title: &str) {
    let (conv, _closed) = conversation();
    let caller = CallerInfo::unverified("zsh › deadbolt");
    let ctx = super::super::super::commands::ReqCtx {
        conv: &conv,
        caller: &caller,
        can_show_kits: false,
        profile: None,
        trace: None,
        socket: "control",
    };
    f.daemon
        .clone()
        .dispatch(
            Command::SiteSave {
                origin: ORIGIN.into(),
                login: None,
                title: title.into(),
                url: format!("{ORIGIN}/login"),
                username: format!("{title}@acme.test"),
                password: PagePassword::Typed(Secret::new("pw-1-secret")),
            },
            &ctx,
        )
        .await
        .unwrap();
}

/// An enrolled profile, by Touch ID (which stays on, for the sign-ins).
async fn enrolled(f: &Fixture, byte: u8) -> Secret {
    touch_id(f);
    let (conv, _closed) = conversation();
    f.daemon
        .browser_enroll(&host(), &conv, Some(&secret(byte)))
        .await
        .unwrap();
    secret(byte)
}

async fn next_login(sub: &Subscription<'_>) -> BrowserLogin {
    loop {
        let changes = tokio::time::timeout(Duration::from_secs(5), sub.next())
            .await
            .expect("no sign-in step");
        if let Some(login) = changes.into_iter().find_map(|c| match c {
            Change::BrowserLogin { login } => Some(login),
            _ => None,
        }) {
            return login;
        }
    }
}

async fn next_card(app: &Subscription<'_>) -> AskPrompt {
    loop {
        let changes = tokio::time::timeout(Duration::from_secs(5), app.next())
            .await
            .expect("no card");
        if let Some(prompt) = changes.into_iter().find_map(|c| match c {
            Change::Ask { prompt } => Some(*prompt),
            _ => None,
        }) {
            return prompt;
        }
    }
}

async fn decide(d: &Arc<Daemon>, prompt: &AskPrompt, decision: AskDecision) {
    let mut app = CallerInfo::unverified("Deadbolt");
    app.class = CallerClass::App;
    let (conv, _closed) = conversation();
    d.ask_decide(&app, &conv, &prompt.id, decision, Vec::new())
        .await
        .unwrap();
}

fn fill_status(reply: Reply) -> FillStatus {
    match reply {
        Reply::BrowserFill { status } => status,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_origin_is_a_pages_origin_and_nothing_more() {
    assert_eq!(page_origin("https://acme.test/").unwrap(), ORIGIN);
    assert_eq!(
        page_origin(" https://Acme.test:8443 ").unwrap(),
        "https://acme.test:8443"
    );
    assert_eq!(
        page_origin("http://localhost:3000").unwrap(),
        "http://localhost:3000"
    );
    for bad in [
        "https://acme.test/login",
        "https://acme.test/?next=1",
        "https://user@acme.test",
        "ftp://acme.test",
        "http://acme.com",
        "acme.test",
    ] {
        assert!(page_origin(bad).is_err(), "{bad}");
    }
}

#[test]
fn exactly_one_ready_tab_across_every_browser_goes() {
    let (a, b) = (
        Browser {
            conn: 1,
            profile: [1; 32],
        },
        Browser {
            conn: 2,
            profile: [2; 32],
        },
    );
    let answers = |pairs: Vec<(u64, Vec<LoginCandidate>)>| {
        pairs
            .into_iter()
            .map(|(k, candidates)| {
                (
                    k,
                    BrowserCandidates {
                        candidates,
                        truncated: false,
                    },
                )
            })
            .collect()
    };
    let (browser, picked) = pick(
        &[a, b],
        &answers(vec![
            (1, vec![tab(4, "x", CandidateState::Hidden)]),
            (2, vec![tab(9, "y", CandidateState::Ready)]),
        ]),
    )
    .unwrap();
    assert_eq!((browser, picked.tab), (b, 9));
    // Every asked browser must answer: an unanswered second profile expires rather than silently allowing.
    assert_eq!(
        pick(
            &[a, b],
            &answers(vec![(1, vec![tab(4, "x", CandidateState::Ready)])]),
        )
        .unwrap_err(),
        FillReason::Expired
    );
    for (got, reason) in [
        (
            vec![
                (1, vec![tab(4, "x", CandidateState::Ready)]),
                (2, vec![tab(9, "y", CandidateState::Ready)]),
            ],
            FillReason::AmbiguousTab,
        ),
        (
            vec![
                (1, vec![tab(4, "x", CandidateState::SignInOff)]),
                (2, vec![]),
            ],
            FillReason::SignInOff,
        ),
        (
            vec![(1, vec![tab(4, "x", CandidateState::Hidden)]), (2, vec![])],
            FillReason::TabHidden,
        ),
        (
            vec![
                (1, vec![tab(4, "x", CandidateState::SignedIn)]),
                (2, vec![]),
            ],
            FillReason::AlreadySignedIn,
        ),
        (
            vec![
                (1, vec![tab(4, "x", CandidateState::NoSignIn)]),
                (2, vec![]),
            ],
            FillReason::NoTab,
        ),
        (vec![(1, vec![]), (2, vec![])], FillReason::NoTab),
    ] {
        assert_eq!(pick(&[a, b], &answers(got)).unwrap_err(), reason);
    }
    // Truncated candidate list refuses as ambiguous even when 1 ready tab was seen.
    let mut trunc = answers(vec![(1, vec![tab(4, "x", CandidateState::Ready)])]);
    trunc.get_mut(&1).unwrap().truncated = true;
    assert_eq!(pick(&[a], &trunc).unwrap_err(), FillReason::AmbiguousTab);
    // Two connections of the same enrolled profile reporting the same tab id dedupe cleanly.
    let a2 = Browser {
        conn: 3,
        profile: [1; 32],
    };
    let (_, deduped) = pick(
        &[a, a2],
        &answers(vec![
            (1, vec![tab(4, "x", CandidateState::Ready)]),
            (3, vec![tab(4, "x", CandidateState::Ready)]),
        ]),
    )
    .unwrap();
    assert_eq!(deduped.tab, 4);
    // A browser that wasn't asked doesn't count.
    assert_eq!(
        pick(
            &[a],
            &answers(vec![
                (1, vec![]),
                (2, vec![tab(9, "y", CandidateState::Ready)])
            ])
        )
        .unwrap_err(),
        FillReason::NoTab
    );
}

/// The whole sign-in: one preflight, one card naming the site and the
/// caller's purpose with no lease, a go to the browser that offered the
/// tab alone, and statuses only that browser can give. The caller hears
/// none of the login's values, title or username.
#[tokio::test]
async fn an_agent_signs_in_with_one_approval_and_hears_only_how_it_went() {
    let f = unlocked().await;
    save_login(&f, "alex").await;
    let profile = enrolled(&f, 1).await;
    let d = f.daemon.clone();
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
                "https://acme.test/",
                None,
                None,
                None,
                "check the dashboard",
                false,
            )
            .await
        }
    });
    let BrowserLogin::Preflight {
        request,
        origin,
        conn,
    } = next_login(&sub).await
    else {
        panic!("expected a preflight");
    };
    assert_eq!(origin, ORIGIN);
    let tabs = LoginReport::Candidates {
        conn,
        candidates: vec![
            tab(7, "doc-a", CandidateState::Ready),
            tab(8, "doc-b", CandidateState::Hidden),
        ],
        truncated: None,
    };
    // Only a browser that was asked answers.
    let error = d
        .browser_login_report(Some(&secret(2)), &request, tabs.clone())
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::Forbidden));
    d.browser_login_report(Some(&profile), &request, tabs)
        .unwrap();

    let card = next_card(&app).await;
    let confirm = card.confirm.clone().expect("a card that brokers nothing");
    assert!(confirm.title.contains("acme.test"), "{}", confirm.title);
    assert_eq!(confirm.allow, "Sign in");
    assert!(card.purpose.contains("dashboard"), "{}", card.purpose);
    decide(&d, &card, AskDecision::AllowOnce).await;

    let BrowserLogin::Go {
        request: going,
        origin,
        login,
        tab,
        document,
    } = next_login(&sub).await
    else {
        panic!("expected go");
    };
    assert_eq!(
        (going.as_str(), origin.as_str(), tab, document.as_str()),
        (request.as_str(), ORIGIN, 7, "doc-a")
    );
    assert!(login.contains(':'), "a login reference: {login}");
    let submitted = LoginReport::Status {
        state: FillState::Submitted,
        reason: None,
    };
    let error = d
        .browser_login_report(Some(&secret(2)), &request, submitted.clone())
        .unwrap_err();
    assert_eq!(code(&error), Some(ErrorCode::Forbidden));
    d.browser_login_report(Some(&profile), &request, submitted)
        .unwrap();

    let reply = fill.await.unwrap().unwrap();
    let said = serde_json::to_string(&reply).unwrap();
    for never in ["pw-1-secret", "alex", &login] {
        assert!(!said.contains(never), "{said}");
    }
    let status = fill_status(reply);
    assert_eq!(
        (status.request.as_str(), status.state),
        (request.as_str(), FillState::Submitted)
    );

    // The page went on to sign in; the last word stays the last word.
    for state in [FillState::SignedIn, FillState::Refused] {
        d.browser_login_report(
            Some(&profile),
            &request,
            LoginReport::Status {
                state,
                reason: None,
            },
        )
        .unwrap();
    }
    let (status_conv, _closed) = conversation();
    let status = fill_status(
        d.browser_fill_status(&status_conv, &request, true)
            .await
            .unwrap(),
    );
    assert_eq!(status.state, FillState::SignedIn);
    assert_eq!(
        code(
            &d.browser_fill_status(&status_conv, "nope", false)
                .await
                .unwrap_err()
        ),
        Some(ErrorCode::NotFound)
    );
}

/// Nothing is asked of the person until there's exactly one login and one
/// visible signed-out tab; a denial fills nothing.
#[tokio::test]
async fn the_person_is_asked_only_for_a_clear_sign_in_and_can_say_no() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    let fill = |item: Option<&'static str>| {
        let d = d.clone();
        tokio::spawn(async move {
            let (conv, _closed) = conversation();
            d.browser_fill(&agent(), &conv, ORIGIN, None, item, None, "sign in", false)
                .await
                .map(fill_status)
        })
    };
    assert_eq!(
        fill(None).await.unwrap().unwrap().reason,
        Some(FillReason::NoLogin)
    );
    save_login(&f, "alex").await;
    save_login(&f, "sam").await;
    assert_eq!(
        fill(None).await.unwrap().unwrap().reason,
        Some(FillReason::AmbiguousLogin)
    );
    let profile = enrolled(&f, 3).await;
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);
    let answer = async |candidates: Vec<LoginCandidate>| {
        let BrowserLogin::Preflight { request, conn, .. } = next_login(&sub).await else {
            panic!("expected a preflight");
        };
        d.browser_login_report(
            Some(&profile),
            &request,
            LoginReport::Candidates {
                conn,
                candidates,
                truncated: None,
            },
        )
        .unwrap();
    };
    for (candidates, reason) in [
        (
            vec![
                tab(1, "a", CandidateState::Ready),
                tab(2, "b", CandidateState::Ready),
            ],
            FillReason::AmbiguousTab,
        ),
        (
            vec![tab(1, "a", CandidateState::Hidden)],
            FillReason::TabHidden,
        ),
        (
            vec![tab(1, "a", CandidateState::SignedIn)],
            FillReason::AlreadySignedIn,
        ),
    ] {
        let going = fill(Some("SAM"));
        answer(candidates).await;
        assert_eq!(going.await.unwrap().unwrap().reason, Some(reason));
    }
    // No card was shown for any of those.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), app.next())
            .await
            .is_err()
    );

    let going = fill(Some("sam"));
    answer(vec![tab(1, "a", CandidateState::Ready)]).await;
    let card = next_card(&app).await;
    decide(&d, &card, AskDecision::Deny).await;
    let status = going.await.unwrap().unwrap();
    assert_eq!(
        (status.state, status.reason),
        (FillState::Refused, Some(FillReason::Denied))
    );
}

/// With no browser watching, the caller is told to wake the tab.
#[tokio::test]
async fn no_awake_browser_says_to_reload_the_tab() {
    let f = unlocked().await;
    save_login(&f, "alex").await;
    let (conv, _closed) = conversation();
    let status = fill_status(
        f.daemon
            .browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                None,
                None,
                "wake check",
                false,
            )
            .await
            .unwrap(),
    );
    assert_eq!(status.reason, Some(FillReason::ExtensionAsleepReloadTab));
}
/// `browser-fill` never honors `auto_approve_vaults`, never grants or reuses a
/// 15-minute `AllowSession` lease, refuses `locked` while locked, and cancels
/// any in-flight sign-in when Deadbolt locks.
#[tokio::test]
async fn never_auto_approves_or_leases_and_cancels_when_locked() {
    let f = unlocked().await;
    // Mark the vault auto-approved in config.toml: HTTP `ask` auto-approves it,
    // `browser-fill` must still require Deadbolt's card + Touch ID every time.
    std::fs::create_dir_all(f.daemon.paths.config.parent().unwrap()).unwrap();
    let prior_cfg = std::fs::read_to_string(&f.daemon.paths.config).unwrap_or_default();
    std::fs::write(
        &f.daemon.paths.config,
        format!("{prior_cfg}\nauto_approve_vaults = [\"personal\"]\n"),
    )
    .unwrap();
    save_login(&f, "alex").await;
    let calls = touch_id(&f);
    let profile = secret(5);
    {
        let (conv, _closed) = conversation();
        f.daemon
            .browser_enroll(&host(), &conv, Some(&profile))
            .await
            .unwrap();
    }
    let before_touches = calls.load(std::sync::atomic::Ordering::SeqCst);
    let d = f.daemon.clone();
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    // Sign-in #1: even if the app sends `AllowSession`, no lease is stored.
    let fill1 = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(&agent(), &conv, ORIGIN, None, None, None, "first", false)
                .await
                .map(fill_status)
        }
    });
    let BrowserLogin::Preflight {
        request: req1,
        conn,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight 1");
    };
    d.browser_login_report(
        Some(&profile),
        &req1,
        LoginReport::Candidates {
            conn,
            candidates: vec![tab(1, "doc-1", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card1 = next_card(&app).await;
    decide(&d, &card1, AskDecision::AllowSession).await;
    let BrowserLogin::Go { request: go1, .. } = next_login(&sub).await else {
        panic!("expected go 1");
    };
    assert_eq!(go1, req1);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        before_touches + 1
    );
    d.browser_login_report(
        Some(&profile),
        &req1,
        LoginReport::Status {
            state: FillState::SignedIn,
            reason: None,
        },
    )
    .unwrap();
    assert_eq!(fill1.await.unwrap().unwrap().state, FillState::SignedIn);

    // Sign-in #2 right after: MUST prompt on the card again (zero lease reuse)
    // and locking mid-flight cancels the browser and settles as `locked`.
    let fill2 = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(&agent(), &conv, ORIGIN, None, None, None, "second", true)
                .await
                .map(fill_status)
        }
    });
    let BrowserLogin::Preflight {
        request: req2,
        conn,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight 2");
    };
    d.browser_login_report(
        Some(&profile),
        &req2,
        LoginReport::Candidates {
            conn,
            candidates: vec![tab(1, "doc-2", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card2 = next_card(&app).await;
    decide(&d, &card2, AskDecision::AllowOnce).await;
    let BrowserLogin::Go { request: go2, .. } = next_login(&sub).await else {
        panic!("expected go 2");
    };
    assert_eq!(go2, req2);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        before_touches + 2
    );
    d.browser_login_report(
        Some(&profile),
        &req2,
        LoginReport::Status {
            state: FillState::Submitted,
            reason: None,
        },
    )
    .unwrap();

    // Lock Deadbolt while `--wait` is following the submitted sign-in.
    {
        let (conv, _closed) = conversation();
        let caller = CallerInfo::unverified("zsh › deadbolt");
        let ctx = super::super::super::commands::ReqCtx {
            conv: &conv,
            caller: &caller,
            can_show_kits: false,
            profile: None,
            trace: None,
            socket: "control",
        };
        d.clone().dispatch(Command::Lock, &ctx).await.unwrap();
    }
    let BrowserLogin::Cancel { request: cancelled } = next_login(&sub).await else {
        panic!("expected cancel on lock");
    };
    assert_eq!(cancelled, req2);
    let status2 = fill2.await.unwrap().unwrap();
    assert_eq!(
        (status2.state, status2.reason),
        (FillState::Refused, Some(FillReason::Locked))
    );

    // Asking while locked refuses with `locked`.
    let (conv, _closed) = conversation();
    let locked_status = fill_status(
        d.browser_fill(
            &agent(),
            &conv,
            ORIGIN,
            None,
            None,
            None,
            "while locked",
            false,
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        (locked_status.state, locked_status.reason),
        (FillState::Refused, Some(FillReason::Locked))
    );
}

/// App-push second factor (`needs_2fa` + `app_push`) stays open while the
/// browser waits for the push approval and settles to `signed_in`, whereas
/// `delivered_code` ends immediately; `--vault` and `--match` narrow cleanly.
#[tokio::test]
async fn app_push_holds_until_signed_in_and_vault_or_match_narrows_cleanly() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    d.with(|s| {
        s.create_vault("work")?;
        super::super::super::items::create(
            s,
            Some("personal"),
            "login",
            Some("Acme Personal".into()),
            vec![
                crate::protocol::FieldInput {
                    name: "url".into(),
                    kind: None,
                    value: format!("{ORIGIN}/login"),
                },
                crate::protocol::FieldInput {
                    name: "username".into(),
                    kind: None,
                    value: "alex@personal.test".into(),
                },
                crate::protocol::FieldInput {
                    name: "password".into(),
                    kind: None,
                    value: "pw-personal".into(),
                },
            ],
        )?;
        super::super::super::items::create(
            s,
            Some("work"),
            "login",
            Some("Acme Brokerage".into()),
            vec![
                crate::protocol::FieldInput {
                    name: "url".into(),
                    kind: None,
                    value: format!("{ORIGIN}/login"),
                },
                crate::protocol::FieldInput {
                    name: "username".into(),
                    kind: None,
                    value: "trader@work.test".into(),
                },
                crate::protocol::FieldInput {
                    name: "password".into(),
                    kind: None,
                    value: "pw-work".into(),
                },
            ],
        )
    })
    .unwrap();

    // Unknown vault refuses as `no_login` without leaking vault names.
    {
        let (conv, _closed) = conversation();
        let status = fill_status(
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                Some("nonexistent"),
                None,
                None,
                "unknown vault",
                false,
            )
            .await
            .unwrap(),
        );
        assert_eq!(status.reason, Some(FillReason::NoLogin));
    }

    let profile = enrolled(&f, 7).await;
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    // Narrow by `--match trader` (matches only work's login) and hold across `app_push` -> `signed_in`.
    let fill = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                Some("work"),
                None,
                Some("trader"),
                "check portfolio",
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
            candidates: vec![tab(3, "doc-push", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card = next_card(&app).await;
    decide(&d, &card, AskDecision::AllowOnce).await;
    let BrowserLogin::Go { .. } = next_login(&sub).await else {
        panic!("expected go");
    };
    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Status {
            state: FillState::Needs2fa,
            reason: Some(FillReason::AppPush),
        },
    )
    .unwrap();
    let initial = fill.await.unwrap().unwrap();
    assert_eq!(
        (initial.state, initial.reason),
        (FillState::Needs2fa, Some(FillReason::AppPush))
    );

    // `browser-fill-status --wait` stays open until the push completes to `signed_in`.
    let waiter = tokio::spawn({
        let d = d.clone();
        let req = request.clone();
        async move {
            let (conv, _closed) = conversation();
            fill_status(d.browser_fill_status(&conv, &req, true).await.unwrap())
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    d.browser_login_report(
        Some(&profile),
        &request,
        LoginReport::Status {
            state: FillState::SignedIn,
            reason: None,
        },
    )
    .unwrap();
    assert_eq!(waiter.await.unwrap().state, FillState::SignedIn);
}

/// Concurrent callers for the same origin never coalesce onto one approval
/// card (the second hears `busy`), the card names the chosen login's title,
/// empty `--purpose` is rejected, and locking while a card is open settles as
/// `locked` rather than `denied` or proceeding after re-unlock.
#[tokio::test]
async fn concurrent_callers_never_piggyback_and_lock_while_prompting_settles_locked() {
    let f = unlocked().await;
    let d = f.daemon.clone();
    save_login(&f, "alex").await;
    save_login(&f, "sam").await;

    // Empty purpose is refused before any work.
    {
        let (conv, _closed) = conversation();
        let err = d
            .browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                Some("alex"),
                None,
                "   ",
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(code(&err), Some(ErrorCode::Failed));
    }

    let profile = enrolled(&f, 9).await;
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    // Caller A asks for `alex` and opens its approval card.
    let fill_a = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &agent(),
                &conv,
                ORIGIN,
                None,
                Some("alex"),
                None,
                "check alex statement",
                false,
            )
            .await
            .map(fill_status)
        }
    });
    let BrowserLogin::Preflight {
        request: req_a,
        conn: conn_a,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight A");
    };
    d.browser_login_report(
        Some(&profile),
        &req_a,
        LoginReport::Candidates {
            conn: conn_a,
            candidates: vec![tab(5, "doc-shared", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let card_a = next_card(&app).await;
    assert!(
        card_a.service.contains("alex"),
        "card must name the chosen login title: {}",
        card_a.service
    );

    // Caller B concurrently asks for `sam` on the same origin while A's card is open:
    // B MUST fail with `ErrorCode::Busy`, NEVER piggybacking on A's approval!
    let fill_b = tokio::spawn({
        let d = d.clone();
        async move {
            let (conv, _closed) = conversation();
            d.browser_fill(
                &CallerInfo::unverified("rogue › deadbolt"),
                &conv,
                ORIGIN,
                None,
                Some("sam"),
                None,
                "hijack with sam",
                false,
            )
            .await
        }
    });
    let BrowserLogin::Preflight {
        request: req_b,
        conn: conn_b,
        ..
    } = next_login(&sub).await
    else {
        panic!("expected preflight B");
    };
    d.browser_login_report(
        Some(&profile),
        &req_b,
        LoginReport::Candidates {
            conn: conn_b,
            candidates: vec![tab(5, "doc-shared", CandidateState::Ready)],
            truncated: None,
        },
    )
    .unwrap();
    let err_b = fill_b.await.unwrap().unwrap_err();
    assert_eq!(code(&err_b), Some(ErrorCode::Busy));

    // Lock Deadbolt while A's card is still open: A MUST settle as `locked` (never `denied`),
    // and no `Go` is ever sent.
    {
        let (conv, _closed) = conversation();
        let caller = CallerInfo::unverified("zsh › deadbolt");
        let ctx = super::super::super::commands::ReqCtx {
            conv: &conv,
            caller: &caller,
            can_show_kits: false,
            profile: None,
            trace: None,
            socket: "control",
        };
        d.clone().dispatch(Command::Lock, &ctx).await.unwrap();
    }
    let status_a = fill_a.await.unwrap().unwrap();
    assert_eq!(
        (status_a.state, status_a.reason),
        (FillState::Refused, Some(FillReason::Locked))
    );
}
