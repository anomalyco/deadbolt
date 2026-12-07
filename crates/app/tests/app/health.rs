//! Headless tests for password health: zero layout shift in `vault-head` when
//! `Done::Health` arrives, risk dots vs upgrade quietness, keyboard navigation
//! inside `Security` (`⇧⌘H`, `1`–`7`, `↑↓`, `O`, `I`, `⏎`), the Fix flow with
//! `url`-aware generation and `Copy current password` (`⇧⌘C`), and forgetting
//! on lock.

use deadbolt_app::daemon::{Done, Failure, Job, Values};
use deadbolt_app::health::{Ask, Tab};
use deadbolt_app::model::App;
use deadbolt_proto::daemon::{FindingKind, HealthReport};
use rune::{Key, Mods, Runtime};
use zeroize::Zeroizing;

use crate::edit::rig;

/// The fixture's report, for a reply that carries it.
fn fixture_report() -> HealthReport {
    rune::tooling::initial_state(&deadbolt_app::spec(), Some("vault-risk"))
        .health
        .report
        .expect("the fixture report")
}

/// Starts an online check on the fixture's vault and returns its tag.
fn start_online(r: &mut crate::edit::Rig) -> u64 {
    r.rt.update(|s, _| s.check_breaches_now());
    let sent = r.sent();
    sent.iter()
        .find_map(|j| match j {
            Job::Health { seq, online: true } => Some(*seq),
            _ => None,
        })
        .expect("the online check is asked for")
}

/// A passive refresh, an ignore, and a breach switch all run while an online
/// check does. None of them may drop its reply, and the check stays the one
/// that ends "Checking…".
#[test]
fn a_running_online_check_is_not_dropped_by_refresh_ignore_or_setting() {
    let mut r = rig("vault-risk");
    r.rt.update(|s, _| s.open_security());
    let online = start_online(&mut r);
    assert!(r.rt.state.health.checking);

    let id = r.rt.state.selected.clone().expect("a selected item");
    r.rt.update(|s, _| {
        s.request_health(false);
        s.set_health_ignored(&id, FindingKind::Weak, true);
        s.toggle_breach_checks();
    });
    let sent = r.sent();
    let refresh = sent
        .iter()
        .find_map(|j| match j {
            Job::Health { seq, online: false } => Some(*seq),
            _ => None,
        })
        .expect("the passive refresh");
    let ignore = sent
        .iter()
        .find_map(|j| match j {
            Job::HealthIgnore { seq, .. } => Some(*seq),
            _ => None,
        })
        .expect("the ignore");
    let setting = sent
        .iter()
        .find_map(|j| match j {
            Job::BreachChecksSet { seq, .. } => Some(*seq),
            _ => None,
        })
        .expect("the breach switch");

    // Their replies land first, in any order: the button still says it's
    // checking, because the online check hasn't answered.
    for (ask, seq) in [(Ask::Refresh, refresh), (Ask::Ignore, ignore)] {
        r.reply(Done::Health {
            ask,
            seq,
            result: Ok(fixture_report()),
        });
        assert!(r.rt.state.health.checking, "{ask:?} must not end the check");
    }
    r.reply(Done::BreachChecksSet {
        seq: setting,
        enabled: true,
        result: Ok(()),
    });
    assert!(r.rt.state.health.checking);

    // The online check's own report lands, and is the one shown.
    let mut report = fixture_report();
    report.counts.breached = 7;
    r.reply(Done::Health {
        ask: Ask::Online,
        seq: online,
        result: Ok(report),
    });
    assert!(!r.rt.state.health.checking);
    assert_eq!(
        r.rt.state.health.report.as_ref().map(|r| r.counts.breached),
        Some(7)
    );
}

/// An online check that fails still ends the wait, so the button is never
/// stuck on "Checking…", and says why in the report's line.
#[test]
fn a_failed_online_check_ends_the_wait() {
    let mut r = rig("vault-risk");
    r.rt.update(|s, _| s.open_security());
    let online = start_online(&mut r);
    r.reply(Done::Health {
        ask: Ask::Online,
        seq: online,
        result: Err(Failure::new("no network")),
    });
    assert!(!r.rt.state.health.checking);
    assert_eq!(r.rt.state.health.error.as_deref(), Some("No network."));
    assert!(r.shows("Check breaches"), "the button is pressable again");
}

/// The breach switch's failure is its own line, and leaves the check that
/// was already running to finish by itself.
#[test]
fn a_failed_breach_switch_does_not_wedge_a_running_check() {
    let mut r = rig("vault-risk");
    r.rt.update(|s, _| s.open_security());
    let online = start_online(&mut r);
    r.rt.update(|s, _| s.toggle_breach_checks());
    let setting = r
        .sent()
        .into_iter()
        .find_map(|j| match j {
            Job::BreachChecksSet { seq, .. } => Some(seq),
            _ => None,
        })
        .expect("the breach switch");
    r.reply(Done::BreachChecksSet {
        seq: setting,
        enabled: true,
        result: Err(Failure::new("config.toml is read-only")),
    });
    assert!(!r.rt.state.health.setting_busy);
    assert!(r.rt.state.health.setting_error.is_some());
    assert!(
        r.rt.state.health.checking,
        "the switch's failure is not the check's"
    );
    r.reply(Done::Health {
        ask: Ask::Online,
        seq: online,
        result: Ok(fixture_report()),
    });
    assert!(!r.rt.state.health.checking);
}

fn rect_of(rt: &Runtime<App>, key: &str) -> [f32; 4] {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("missing element {key}"))
        .rect
}

#[test]
fn vault_head_keeps_exact_height_when_health_arrives_and_clears_on_lock() {
    let mut r = rig("vault");
    let before = rect_of(&r.rt, "vault-head");
    let list_before = rect_of(&r.rt, "list");

    // Extract the fixture report from `vault-risk` and apply it via `Done::Health`.
    let sample = rune::tooling::initial_state(&deadbolt_app::spec(), Some("vault-risk"));
    let report: HealthReport = sample.health.report.expect("fixture report");
    r.rt.update(|s, _| s.request_health(false));
    let seq = r
        .sent()
        .into_iter()
        .find_map(|j| match j {
            Job::Health { seq, online: false } => Some(seq),
            _ => None,
        })
        .expect("health job sent");
    r.reply(Done::Health {
        ask: Ask::Refresh,
        seq,
        result: Ok(report),
    });

    assert!(r.shows("4 risks"));
    assert!(r.shows("Exposed in 14,203 data breaches"));
    assert!(r.shows("Login · Changed Mar 14, 2024"));

    let after = rect_of(&r.rt, "vault-head");
    let list_after = rect_of(&r.rt, "list");
    assert_eq!(
        before[3], after[3],
        "vault-head height must not shift ({before:?} vs {after:?})"
    );
    assert_eq!(
        list_before[1], list_after[1],
        "item list y-origin must not shift"
    );

    // Upgrade-only item (`gitlab.com`, PasskeyAvailable) gets no risk dot in the sidebar,
    // while risk items (`github.com`, `Linear`, `Cloudflare`, `Hetzner`) do.
    let gitlab =
        r.rt.state
            .items
            .iter()
            .find(|i| i.label == "gitlab.com")
            .unwrap();
    assert_eq!(r.rt.state.health.risk_for(&gitlab.id), None);

    // Locking wipes the health report completely.
    r.command('l');
    assert!(r.sent().into_iter().any(|j| matches!(j, Job::Lock)));
    r.reply(Done::Locked(Ok(())));
    assert!(r.rt.state.health.report.is_none());
    assert!(!r.rt.state.security_open());
}

#[test]
fn security_view_navigates_tabs_opens_change_urls_ignores_and_runs_fix_flow() {
    let mut r = rig("vault-risk");
    let board = rune::clipboard::memory();
    r.rt.use_clipboard(&board);
    let clip = || board.text().map(|t| t.as_str().to_owned());

    // ⇧⌘H opens the Security view.
    r.press(
        Key::Command('h'),
        Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    );
    assert!(r.rt.state.security_open());
    assert_eq!(r.rt.state.health.tab, Tab::Risks);

    // Category tabs `1`–`6` switch cleanly via keyboard.
    r.tap(Key::Text("3".into()));
    assert_eq!(r.rt.state.health.tab, Tab::Reused);
    assert_eq!(r.rt.state.health.rows().len(), 2);

    r.tap(Key::Text("6".into()));
    assert_eq!(r.rt.state.health.tab, Tab::Passkeys);
    assert_eq!(r.rt.state.health.rows().len(), 1);

    r.tap(Key::Text("1".into()));
    assert_eq!(r.rt.state.health.tab, Tab::Risks);
    assert_eq!(r.rt.state.health.row, 0);

    // `O` on `github.com` opens its direct `change-urls.json` page rather than bare homepage.
    r.tap(Key::Text("o".into()));
    assert_eq!(
        r.rt.take_url_requests(),
        vec!["https://github.com/settings/security".to_owned()]
    );

    // `I` sends `Job::HealthIgnore` for the active row's finding.
    r.tap(Key::Text("i".into()));
    assert!(r.sent().into_iter().any(|j| matches!(
        j,
        Job::HealthIgnore {
            kind: FindingKind::Breached,
            ignored: true,
            ..
        }
    )));

    // `⏎` starts the Fix flow on `github.com`: closes Security, opens the edit form,
    // passes `url: Some("https://github.com")` to `Job::Generate`, copies the new candidate
    // when it lands, and preserves `⇧⌘C` (`Copy current password`) from `base`.
    r.tap(Key::Enter);
    assert!(!r.rt.state.security_open());
    assert!(r.rt.state.editing());

    let gen_seq = r
        .sent()
        .into_iter()
        .find_map(|j| match j {
            Job::Generate {
                url: Some(url),
                seq,
                ..
            } => {
                assert_eq!(url, "https://github.com");
                Some(seq)
            }
            _ => None,
        })
        .expect("expected Generate with url");

    r.reply(Done::Generated {
        seq: gen_seq,
        result: Ok(Zeroizing::new("NewStrongCandidate#2026!".into())),
    });

    // Candidate is revealed in the input and copied to the concealed clipboard.
    assert_eq!(r.value("password"), "NewStrongCandidate#2026!");
    assert!(r.input("password").edit.is_revealed());
    assert_eq!(clip().as_deref(), Some("NewStrongCandidate#2026!"));
    // A Fix opens with the generator's controls, there to rotate the password.
    assert!(r.at("generator").is_some(), "Length and Symbols show");
    assert!(r.rt.state.edit.form.as_ref().unwrap().fixing);

    // Website asks for Current Password first: `⇧⌘C` copies the old password from `base`
    // while keeping `NewStrongCandidate#2026!` in the form field!
    r.press(
        Key::Command('c'),
        Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    );
    assert_eq!(clip().as_deref(), Some("correct-horse-battery-staple"));
    assert_eq!(r.value("password"), "NewStrongCandidate#2026!");
}

/// A Fix candidate still on its way when the person types their own is
/// dropped: it neither replaces what they typed nor reaches the clipboard.
/// The Fix keeps its controls.
#[test]
fn a_fix_candidate_landing_after_typing_is_dropped() {
    let mut r = rig("vault-risk");
    let board = rune::clipboard::memory();
    r.rt.use_clipboard(&board);
    let item = r.rt.state.detail.clone().unwrap();
    let id = item.id.clone();
    r.sent();
    r.rt.update(move |s, tx| s.fix_finding(&id, Some(FindingKind::Breached), tx));
    r.settle(0.05);
    if !r.rt.state.editing() {
        let seq = r.take_get(Some(&item.id));
        r.reply(Done::Item {
            seq,
            result: Ok(Values::new(item)),
        });
    }
    assert!(r.rt.state.edit.form.as_ref().unwrap().fixing);
    let pending = r.take_generate();
    r.focus("password");
    r.command('a');
    r.type_text("typed-by-hand");
    r.reply(Done::Generated {
        seq: pending,
        result: Ok(Zeroizing::new("late-Candidate-9".into())),
    });
    assert_eq!(r.value("password"), "typed-by-hand");
    assert!(board.text().is_none(), "nothing copied");
    assert!(r.at("generator").is_some(), "a Fix keeps its controls");
}

#[test]
fn late_fix_read_preserves_a_new_item() {
    let mut r = rig("vault-risk");
    let item = r.rt.state.detail.clone().unwrap();
    r.rt.update(|s, tx| {
        s.select(None);
        s.fix_finding(&item.id, Some(FindingKind::Breached), tx);
    });
    let seq = r.take_get(Some(&item.id));
    assert!(r.rt.state.health.pending_fix.is_some());
    r.new_item();
    r.rt.update(|s, _| s.generate());
    r.fill("username", "new-account");
    let generating = r.take_generate();
    assert!(r.rt.state.health.pending_fix.is_none());
    r.reply(Done::Item {
        seq,
        result: Ok(Values::new(item)),
    });
    assert!(r.rt.state.edit.form.as_ref().unwrap().is_new());
    assert_eq!(r.value("username"), "new-account");
    assert_eq!(r.rt.state.generating(), Some(generating));
    assert!(!r.sent().iter().any(|j| matches!(j, Job::Generate { .. })));
}

#[test]
fn navigating_or_a_failed_read_cancels_a_pending_fix() {
    for cancel in ["selection", "pane", "failure"] {
        let mut r = rig("vault-risk");
        let board = rune::clipboard::memory();
        r.rt.use_clipboard(&board);
        let item = r.rt.state.detail.clone().unwrap();
        r.rt.update(|s, tx| {
            s.select(None);
            s.fix_finding(&item.id, Some(FindingKind::Breached), tx);
        });
        let seq = r.take_get(Some(&item.id));
        assert!(r.rt.state.health.pending_fix.is_some());
        let seq = match cancel {
            "selection" => {
                r.rt.update(|s, _| {
                    s.select(None);
                    s.select(Some(item.id.clone()));
                });
                r.take_get(Some(&item.id))
            }
            "pane" => {
                r.rt.update(|s, _| s.open_security());
                seq
            }
            _ => {
                r.reply(Done::Item {
                    seq,
                    result: Err(Failure {
                        code: None,
                        message: "Read failed".into(),
                    }),
                });
                seq
            }
        };
        assert!(r.rt.state.health.pending_fix.is_none(), "{cancel}");
        r.reply(Done::Item {
            seq,
            result: Ok(Values::new(item.clone())),
        });
        assert!(!r.rt.state.editing(), "{cancel} must not open a Fix form");
        // Returning to the item and refreshing it must not revive the old intent.
        r.rt.update(|s, _| s.close_security());
        r.reply(Done::Item {
            seq,
            result: Ok(Values::new(item)),
        });
        assert!(!r.rt.state.editing());
        assert!(!r.sent().iter().any(|j| matches!(j, Job::Generate { .. })));
        assert!(board.text().is_none());
    }
}
