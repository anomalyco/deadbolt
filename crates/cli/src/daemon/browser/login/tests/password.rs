use super::*;

#[tokio::test]
async fn only_committed_values_reach_the_chosen_profile_and_never_the_caller() {
    let f = unlocked().await;
    let profile = enrolled(&f, 1).await;
    let d = f.daemon.clone();
    let sub = d
        .watchers
        .subscribe_browser(ProfileId::of(&profile).unwrap().0);
    let app = d.watchers.subscribe(true);

    for step in ["missing", "changed", "create", "update", "denied"] {
        let create = matches!(step, "missing" | "changed" | "create");
        let fill = tokio::spawn({
            let d = d.clone();
            async move {
                let (conv, _closed) = conversation();
                d.browser_set_password(
                    &agent(),
                    &conv,
                    ORIGIN,
                    None,
                    (!create).then_some("Account"),
                    create.then_some("Account"),
                    create.then_some("alex@example.test"),
                    "register\n\u{202e} now",
                )
                .await
                .unwrap()
            }
        });
        let BrowserLogin::PasswordProbe {
            request,
            conn,
            origin,
        } = next_login(&sub).await
        else {
            panic!("probe")
        };
        assert_eq!(origin, ORIGIN);
        d.browser_login_report(
            Some(&profile),
            &request,
            LoginReport::Candidates {
                conn,
                candidates: if step == "missing" {
                    vec![]
                } else {
                    vec![tab(7, "doc", CandidateState::Ready)]
                },
                truncated: None,
            },
        )
        .unwrap();
        let saved = || {
            d.with(|s| Ok(deadbolt_engine::autofill::list(s, ORIGIN)?.1))
                .unwrap()
        };
        if step == "missing" {
            assert_eq!(
                fill_status(fill.await.unwrap()).reason,
                Some(FillReason::NoForm)
            );
            assert!(saved().is_empty());
            continue;
        }
        let card = next_card(&app).await;
        let confirm = card.confirm.as_ref().unwrap();
        assert_eq!(card.destination, ORIGIN);
        assert_eq!(card.service, "Account");
        assert!(!card.vault.is_empty());
        assert_eq!(confirm.username.as_deref(), Some("alex@example.test"));
        assert_eq!(
            confirm.title,
            if create {
                "Generate & save new login"
            } else {
                "Generate & update password"
            }
        );
        assert!(!card.purpose.contains(['\n', '\u{202e}']));
        if step == "denied" {
            decide(&d, &card, AskDecision::Deny).await;
            assert_eq!(
                fill_status(fill.await.unwrap()).reason,
                Some(FillReason::Denied)
            );
            continue;
        }
        decide(&d, &card, AskDecision::AllowOnce).await;
        let BrowserLogin::PasswordPrepare { tab, document, .. } = next_login(&sub).await else {
            panic!("prepare")
        };
        assert_eq!((tab, document.as_str()), (7, "doc"));
        if create {
            assert!(saved().is_empty());
        }
        let ready = LoginReport::PasswordReady {
            field: (step != "changed").then(Default::default),
        };
        assert!(
            d.browser_login_report(Some(&secret(2)), &request, ready.clone())
                .is_err()
        );
        d.browser_login_report(Some(&profile), &request, ready.clone())
            .unwrap();
        assert!(
            d.browser_login_report(Some(&profile), &request, ready)
                .is_err()
        );
        if step == "changed" {
            assert_eq!(
                fill_status(fill.await.unwrap()).reason,
                Some(FillReason::NoForm)
            );
            assert!(saved().is_empty());
            continue;
        }
        let instruction = next_login(&sub).await;
        let debug = format!("{instruction:?}");
        let BrowserLogin::PasswordFill { password, .. } = instruction else {
            panic!("fill")
        };
        let items = saved();
        assert_eq!(items.len(), 1);
        let stored = d
            .with(|s| {
                let (_, item) = deadbolt_engine::autofill::find_owned(
                    s,
                    &items[0].login,
                    &deadbolt_engine::autofill::site(ORIGIN)?,
                )?;
                Ok(deadbolt_engine::autofill::value(&item, "password") == Some(password.expose()))
            })
            .unwrap();
        assert!(stored);
        let state = if create {
            FillState::Filled
        } else {
            FillState::Refused
        };
        d.browser_login_report(
            Some(&profile),
            &request,
            LoginReport::Status {
                state,
                reason: None,
            },
        )
        .unwrap();
        let status = fill_status(fill.await.unwrap());
        assert_eq!(
            status.state,
            if create {
                FillState::FilledAndSaved
            } else {
                FillState::Saved
            }
        );
        assert!(!debug.contains(password.expose()));
        let answer = serde_json::to_string(&status).unwrap();
        assert!(
            !answer.contains(password.expose())
                && !answer.contains("alex")
                && !answer.contains("Account")
        );
    }
}
