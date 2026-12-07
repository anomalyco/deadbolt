use deadbolt_proto::daemon::Change;
use rune::{Env, Runtime};

use super::unlock::unlock_message;
use super::{App, Failure, Screen, take_secret};
use crate::daemon::{Done, Values};

#[test]
fn a_backed_off_unlock_says_when_to_try_again() {
    use deadbolt_proto::daemon::ErrorCode;
    let backed_off = Failure {
        code: Some(ErrorCode::RateLimited),
        message: "Too many wrong passphrases. Try again in 30 s.".into(),
    };
    assert_eq!(
        unlock_message(&backed_off),
        "Too many wrong passphrases. Try again in 30 s."
    );
    let wrong = Failure {
        code: Some(ErrorCode::WrongPassphrase),
        message: "wrong passphrase".into(),
    };
    assert_eq!(
        unlock_message(&wrong),
        "That passphrase didn't unlock this device."
    );
}

#[test]
fn take_secret_empties_the_field() {
    let mut f = rune::TextEdit::new("").secure();
    f.paste("hunter22");
    f.focused = true;
    assert_eq!(take_secret(&mut f).as_str(), "hunter22");
    assert_eq!((f.text.as_str(), f.focus, f.anchor), ("", 0, 0));
    assert!(f.focused && f.is_secure());
}

fn vault() -> Runtime<App> {
    main("vault")
}

fn main(scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&crate::spec(), Some(scene));
    Runtime::new(
        app,
        crate::view::app,
        (820.0, 540.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    )
}

fn panel(scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(&crate::panel::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        crate::panel::view::panel,
        crate::panel::SIZE,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.frame(0.0);
    rt
}

fn forgotten(app: &App) -> bool {
    app.items.is_empty() && app.detail.is_none() && app.selected.is_none() && !app.loaded
}

/// A list or an item fetched before a lock, a stop or a lost watch can land
/// after it. It must not bring the values back, not even once the vault is
/// open again.
#[test]
fn replies_from_before_a_lock_are_dropped() {
    let ends: [fn() -> Done; 3] = [
        || Done::Changed(Change::Locked),
        || Done::Changed(Change::Stopping),
        || Done::WatchLost,
    ];
    for end in ends {
        let mut rt = vault();
        let unlocked = rt.state.status.clone();
        let (generation, seq) = (rt.state.generation, rt.state.seq);
        let item = rt.state.detail.clone().expect("the scene shows an item");
        let items = rt.state.items.clone();
        let late = |rt: &mut Runtime<App>| {
            let (item, items) = (item.clone(), items.clone());
            rt.update(|s, tx| {
                s.apply(
                    Done::Item {
                        seq,
                        result: Ok(Values::new(item)),
                    },
                    tx,
                );
                s.apply(
                    Done::Items {
                        generation,
                        result: Ok(items),
                    },
                    tx,
                );
            });
        };

        rt.update(|s, tx| s.apply(end(), tx));
        assert_eq!(rt.state.screen, Screen::Locked);
        late(&mut rt);
        assert!(forgotten(&rt.state), "repopulated while locked");

        // Unlocked again (the new list is in flight): the old replies still don't count.
        rt.update(|s, tx| s.apply(Done::Status(unlocked.clone()), tx));
        assert_eq!(rt.state.screen, Screen::Vault);
        late(&mut rt);
        assert!(forgotten(&rt.state), "repopulated after unlocking");
    }
}

/// An unlock whose list fails (the default vault is unavailable) leaves
/// nothing loaded and nothing selected; the failure must still show rather
/// than a blank, still-loading page.
#[test]
fn a_failed_list_after_unlocking_says_why() {
    let mut rt = vault();
    let unlocked = rt.state.status.clone();
    rt.update(|s, tx| s.apply(Done::Changed(Change::Locked), tx));
    rt.update(|s, tx| s.apply(Done::Status(unlocked.clone()), tx));
    assert_eq!(rt.state.screen, Screen::Vault);
    let generation = rt.state.generation;
    let message = "vault Work (abc) is unavailable: bad history; its stored entries are retained";
    rt.update(|s, tx| {
        s.apply(
            Done::Items {
                generation,
                result: Err(Failure::new(message)),
            },
            tx,
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.loaded && rt.state.selected_item().is_none());
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.text.as_deref().is_some_and(|t| t.contains(message))),
        "shows the list failure"
    );
}

/// The panel forgets everything as it hides; a lock and the replies to
/// what it asked before, landing while it's hidden, bring nothing back.
#[test]
fn a_hidden_panel_keeps_nothing() {
    let mut rt = panel("filtering");
    let item = rt.state.detail.clone().expect("the scene shows an item");
    let items = rt.state.items.clone();
    let (generation, seq) = (rt.state.generation, rt.state.seq);
    rt.update(|s, tx| s.dismiss(tx));
    for _ in 0..30 {
        rt.frame(1.0 / 60.0);
    }
    assert_eq!(rt.state.panel_phase(), Some(crate::panel::Phase::Hidden));
    assert!(forgotten(&rt.state));
    assert_eq!(rt.state.search.text, "", "the query too");

    rt.update(|s, tx| {
        s.apply(Done::Changed(Change::Locked), tx);
        s.apply(
            Done::Item {
                seq,
                result: Ok(Values::new(item)),
            },
            tx,
        );
        s.apply(
            Done::Items {
                generation,
                result: Ok(items),
            },
            tx,
        );
    });
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(forgotten(&rt.state));
}

/// A part-typed passphrase goes as soon as either window leaves Locked
/// without it: unlocked elsewhere (the other window, the CLI), the daemon
/// gone, or the device reset to onboarding.
#[test]
fn leaving_locked_wipes_a_part_typed_passphrase() {
    let windows: [fn() -> Runtime<App>; 2] = [|| main("locked"), || panel("locked")];
    let exits: [fn(&App) -> Done; 3] = [
        |s| {
            let mut status = s.status.clone().expect("the scene has a status");
            status.unlocked = true;
            Done::Status(Some(status))
        },
        |_| Done::Status(None),
        |s| {
            let mut status = s.status.clone().expect("the scene has a status");
            status.initialized = false;
            Done::Status(Some(status))
        },
    ];
    for window in windows {
        for exit in exits {
            let mut rt = window();
            assert_eq!(rt.state.screen, Screen::Locked);
            rt.update(|s, _| {
                s.passphrase.paste("hunt");
                s.passphrase_changed();
            });
            rt.update(|s, tx| {
                let done = exit(s);
                s.apply(done, tx);
            });
            assert_ne!(rt.state.screen, Screen::Locked);
            assert_eq!(rt.state.passphrase.text, "", "left {:?}", rt.state.screen);
        }
    }
}

/// A connect that fails ends like a daemon that stopped: what was read
/// from the vault goes, and nothing stays waiting on a reply. It used to
/// swap the screen alone, leaving the items, the open item and a pending
/// unlock behind "Deadbolt couldn't start".
#[test]
fn a_failed_connect_drops_what_the_daemon_gave() {
    let stopped = |done: Done| {
        let mut rt = vault();
        assert!(!rt.state.items.is_empty(), "the scene has items");
        rt.update(|s, tx| {
            s.unlocking = true;
            s.touch_id_unlocking = true;
            s.apply(done, tx);
        });
        rt.state
    };
    let failed = stopped(Done::Connected(Err(Failure::new("no daemon"))));
    assert_eq!(failed.screen, Screen::Failed("no daemon".into()));
    assert!(failed.items.is_empty() && !failed.loaded);
    assert!(failed.selected.is_none());
    assert!(!failed.unlocking && !failed.touch_id_unlocking);

    // The same end as the daemon stopping under a running app.
    let gone = stopped(Done::Status(None));
    assert_eq!(
        (failed.generation, failed.items.len(), failed.unlocking),
        (gone.generation, gone.items.len(), gone.unlocking)
    );
}

#[test]
fn touch_id_auto_prompts_on_launch_and_focus_never_on_background_lock() {
    use crate::daemon::{Daemon, Failure, Job};
    use deadbolt_proto::daemon::ErrorCode;

    let mut rt = vault();
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    if let Some(st) = &mut rt.state.status {
        st.touch_id_available = true;
        st.touch_id_enabled = true;
    }
    let mut locked_status = rt.state.status.clone().unwrap();
    locked_status.unlocked = false;
    locked_status.touch_id_ready = true;

    // Window loses focus (user switches to another app), then daemon locks in background.
    rt.update(|s, tx| s.main_focus(false, tx));
    rt.update(|s, tx| {
        s.apply(Done::Changed(Change::Locked), tx);
        s.apply(Done::Status(Some(locked_status.clone())), tx);
    });
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::UnlockBiometric)),
        "background lock must not prompt Touch ID"
    );

    // User brings the window forward: Touch ID auto-prompts once.
    rt.update(|s, tx| s.main_focus(true, tx));
    assert!(
        jobs.try_iter().any(|j| matches!(j, Job::UnlockBiometric)),
        "focusing the locked window prompts Touch ID"
    );
    assert!(rt.state.touch_id_unlocking);

    // The macOS Touch ID sheet takes and returns focus when cancelled;
    // it must not re-prompt in a loop.
    rt.update(|s, tx| s.main_focus(false, tx));
    rt.update(|s, tx| {
        s.apply(
            Done::UnlockedBiometric(Err((
                Failure {
                    code: Some(ErrorCode::Cancelled),
                    message: "Touch ID was cancelled: user cancel".into(),
                },
                Some(Box::new(locked_status.clone())),
            ))),
            tx,
        );
        s.main_focus(true, tx);
    });
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::UnlockBiometric)),
        "cancelling Touch ID must not loop on focus return"
    );
    assert_eq!(rt.state.unlock_error, None);
    assert!(rt.state.passphrase.focused);

    // If the biometric slot was reset, the lock screen says so and hides Use Touch ID.
    let mut reset_status = locked_status.clone();
    reset_status.touch_id_ready = false;
    reset_status.touch_id_reset = true;
    rt.update(|s, tx| {
        s.unlock_touch_id();
        s.apply(
            Done::UnlockedBiometric(Err((
                Failure::new("Touch ID was reset (expired after 14 days); enter your passphrase"),
                Some(Box::new(reset_status)),
            ))),
            tx,
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.touch_id_reset());
    assert!(!rt.state.touch_id_ready());
    assert!(
        rt.elements().iter().any(|e| {
            e.text
                .as_deref()
                .is_some_and(|t| t.contains("Touch ID was reset; enter your passphrase"))
        }),
        "shows reset notice"
    );
    assert!(rt.find("touch-id").is_none());

    // When Touch ID is enabled in config.toml before a biometric slot has ever
    // been enrolled (`touch_id_reset == false`, `touch_id_ready == false`),
    // the lock screen asks for the passphrase once rather than claiming a reset.
    let mut never_enrolled_status = locked_status.clone();
    never_enrolled_status.touch_id_ready = false;
    never_enrolled_status.touch_id_reset = false;
    rt.update(|s, tx| {
        s.apply(Done::Status(Some(never_enrolled_status)), tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(!rt.state.touch_id_reset());
    assert!(!rt.state.touch_id_ready());
    assert!(
        rt.elements().iter().any(|e| {
            e.text.as_deref().is_some_and(|t| {
                t.contains("Enter your passphrase once to finish turning on Touch ID")
            })
        }),
        "shows first-time finish setup notice instead of reset notice"
    );

    // Hidden main window (`window_focused == false` on `--panel` launch) does not
    // auto-prompt on `Connected` until the window is actually focused.
    let mut hidden = App::new(Daemon::offline());
    let (hidden_daemon, hidden_jobs, _hidden_replies) = Daemon::scripted();
    hidden.daemon = hidden_daemon;
    assert!(!hidden.window_focused);
    hidden.apply(
        Done::Connected(Ok(locked_status.clone())),
        &mut rune::Tx::default(),
    );
    assert_eq!(hidden.screen, Screen::Locked);
    assert!(
        !hidden_jobs
            .try_iter()
            .any(|j| matches!(j, Job::UnlockBiometric)),
        "unfocused main window must not auto-prompt on Connected"
    );
    hidden.main_focus(true, &mut rune::Tx::default());
    assert!(
        hidden_jobs
            .try_iter()
            .any(|j| matches!(j, Job::UnlockBiometric)),
        "focusing main window after Connected prompts Touch ID"
    );
}

/// Entering Locked focuses the passphrase once. A status refresh while the
/// lock screen is already up leaves the keys where the person put them (on
/// Use Touch ID, say) instead of pulling them back every tick.
#[test]
fn a_status_refresh_on_the_lock_screen_keeps_the_keys_where_they_were() {
    let mut rt = main("locked-touch-id");
    assert!(rt.state.passphrase.focused, "entering Locked focuses it");

    // The person moves to Use Touch ID, as a click or ⇥ would.
    rt.update(|s, _| s.passphrase.focused = false);
    let status = rt.state.status.clone().unwrap();
    rt.update(move |s, tx| s.apply(Done::Status(Some(status)), tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(
        !rt.state.passphrase.focused,
        "a refresh must not yank the keys back"
    );

    // Coming to Locked from the vault still puts them in the passphrase.
    let mut rt = main("vault");
    let mut locked = rt.state.status.clone().unwrap();
    locked.unlocked = false;
    rt.update(move |s, tx| s.apply(Done::Status(Some(locked)), tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(rt.state.passphrase.focused);
}

#[test]
fn quick_panel_touch_id_unlocks_and_dismisses_if_unfocused_on_cancel() {
    use crate::daemon::{Daemon, Failure, Job};
    use crate::panel::Phase;

    let mut rt = panel("locked-touch-id");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let locked_status = rt.state.status.clone().unwrap();
    let mut unlocked_status = locked_status.clone();
    unlocked_status.unlocked = true;
    unlocked_status.touch_id_ready = false;

    // Summoning the locked panel marks it focused and auto-prompts Touch ID.
    rt.update(|s, tx| s.summon(tx));
    assert!(rt.state.window_focused);
    assert!(
        jobs.try_iter().any(|j| matches!(j, Job::UnlockBiometric)),
        "summon prompts Touch ID"
    );
    assert!(rt.state.touch_id_unlocking);

    // Focus loss while the Touch ID sheet is up does not immediately dismiss the panel.
    rt.update(|s, tx| s.panel_focus(false, tx));
    assert_eq!(rt.state.panel_phase(), Some(Phase::Open));

    // If the Touch ID prompt fails/cancels while the panel is still unfocused
    // (user clicked away to another app), the panel dismisses itself.
    rt.update(|s, tx| {
        s.apply(
            Done::UnlockedBiometric(Err((
                Failure {
                    code: Some(deadbolt_proto::daemon::ErrorCode::Cancelled),
                    message: "Touch ID prompt was cancelled".into(),
                },
                Some(Box::new(locked_status)),
            ))),
            tx,
        );
    });
    assert!(matches!(
        rt.state.panel_phase(),
        Some(Phase::Closing { .. })
    ));

    // Summon again and complete Touch ID: the panel enters the vault and
    // re-arms focus so a subsequent blur dismisses it.
    rt.update(|s, tx| s.summon(tx));
    rt.update(|s, tx| s.panel_focus(false, tx));
    rt.update(|s, tx| {
        s.apply(Done::UnlockedBiometric(Ok(unlocked_status)), tx);
    });
    assert_eq!(rt.state.screen, Screen::Vault);
    assert_eq!(rt.state.panel_phase(), Some(Phase::Open));
    assert!(rt.state.search.focused);
    assert!(rt.state.window_focused);

    rt.update(|s, tx| s.panel_focus(false, tx));
    assert!(matches!(
        rt.state.panel_phase(),
        Some(Phase::Closing { .. })
    ));
}

#[test]
fn ssh_key_generator_fills_the_new_item() {
    use crate::daemon::{Daemon, Job};
    use crate::ssh::SshGeneratedKey;
    use deadbolt_proto::daemon::SshKeyKind;
    use zeroize::Zeroizing;

    let mut rt = main("vault");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;

    // Generating an SSH key on a new SSH item fills private-key, public-key, and fingerprint.
    rt.update(|s, _| {
        s.new_item();
        s.choose_type("ssh");
        s.set_ssh_kind(SshKeyKind::EcdsaP256);
        s.generate_ssh_key();
    });
    let seq = jobs
        .try_iter()
        .find_map(|j| match j {
            Job::SshGenerate {
                kind: SshKeyKind::EcdsaP256,
                seq,
                ..
            } => Some(seq),
            _ => None,
        })
        .expect("SshGenerate queued");
    rt.update(|s, tx| {
        s.apply(
            Done::SshGenerated {
                seq,
                result: Ok(SshGeneratedKey {
                    private_key: Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----".into()),
                    public_key: "ecdsa-sha2-nistp256 AAAAE2VjZHNh alice@laptop".into(),
                    fingerprint: "SHA256:testfp".into(),
                    comment: Some("alice@laptop".into()),
                }),
            },
            tx,
        );
    });
    let form = rt.state.edit.form.as_ref().unwrap();
    let val = |name: &str| {
        form.fields
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .edit
            .text
            .as_str()
    };
    assert_eq!(
        val("public-key"),
        "ecdsa-sha2-nistp256 AAAAE2VjZHNh alice@laptop"
    );
    assert_eq!(val("fingerprint"), "SHA256:testfp");
    assert_eq!(val("comment"), "alice@laptop");
}

#[test]
fn leaving_locked_clears_a_stale_unlock_error_and_ignores_late_failures() {
    use deadbolt_proto::daemon::ErrorCode;

    let mut rt = main("locked-error");
    assert!(rt.state.unlock_error.is_some());
    let mut unlocked = rt.state.status.clone().unwrap();
    unlocked.unlocked = true;

    // Unlocked from the CLI or the other window: the error goes with Locked.
    rt.update(|s, tx| s.apply(Done::Status(Some(unlocked)), tx));
    assert_eq!(rt.state.screen, Screen::Vault);
    assert_eq!(rt.state.unlock_error, None);

    // A late failed passphrase attempt from before the unlock doesn't set an error
    // or pull focus away from the vault.
    rt.update(|s, tx| {
        s.apply(
            Done::Unlocked(Err(Failure {
                code: Some(ErrorCode::Failed),
                message: "wrong passphrase".into(),
            })),
            tx,
        );
    });
    assert_eq!(rt.state.unlock_error, None);
    assert!(!rt.state.passphrase.focused);

    // Locking later starts with a clean passphrase field.
    rt.update(|s, tx| s.apply(Done::Changed(Change::Locked), tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.unlock_error, None);
}

#[test]
fn an_idle_stretch_before_a_copy_or_selection_keeps_its_full_window() {
    let idle = |rt: &mut Runtime<App>, secs: f64| {
        let poll = rt.poll.take();
        rt.frame(secs);
        rt.poll = poll;
    };
    let board = rune::clipboard::memory();
    let mut rt = vault();
    rt.use_clipboard(&board);
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.frame(1.0);

    // Sitting idle for 40 s (longer than CLEAR_AFTER = 30 s) before copying
    // must start the 30 s countdown on the frame after the copy, not clear at once.
    idle(&mut rt, 40.0);
    rt.update(|s, tx| s.copy_field("password", tx));
    rt.frame(1.0 / 60.0);
    assert_eq!(
        board.text().map(|t| t.as_str().to_owned()).as_deref(),
        Some("correct-horse-battery-staple")
    );
    assert_eq!(rt.state.copy.as_ref().map(|c| c.shown), Some(30));

    // Likewise, clicking an uncached row after a pause still holds the cached
    // page before it for `HOLD`.
    let current = rt.state.detail.clone().unwrap();
    rt.update(|s, _| s.cache.insert(&current, None, s.clock));
    let other = rt
        .state
        .items
        .iter()
        .find(|i| i.id != current.id)
        .unwrap()
        .id
        .clone();
    idle(&mut rt, 10.0);
    rt.update(|s, _| s.select(Some(other)));
    rt.frame(1.0 / 60.0);
    let (head, full) = rt.state.page_view().unwrap();
    assert_eq!(head.id, current.id);
    assert!(full.is_some());
}

/// A code request is tagged with the request sequence it was made under. A
/// list refresh bumps that sequence, so the reply is dropped and the next
/// tick must ask again instead of waiting on a request that can't land.
#[test]
fn a_code_request_superseded_by_a_refresh_is_asked_for_again() {
    use crate::daemon::{Daemon, Job};

    let mut rt = vault();
    let (daemon, jobs, _) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, tx| {
        let otp = s.otp.as_mut().unwrap();
        assert!(otp.code.is_some(), "the vault scene's login has a code");
        otp.until = -1.0;
        s.tick_code(s.clock, tx);
    });
    let asked = |jobs: &std::sync::mpsc::Receiver<Job>| -> Vec<u64> {
        jobs.try_iter()
            .filter_map(|job| match job {
                Job::Code { seq, .. } => Some(seq),
                _ => None,
            })
            .collect()
    };
    assert_eq!(asked(&jobs), [rt.state.seq()], "one ask");

    // A list lands with the same selection: it bumps `seq`, so the daemon's
    // reply is tagged for an older request and dropped.
    rt.update(|s, _| s.seq += 1);

    rt.update(|s, tx| s.tick_code(s.clock, tx));
    assert_eq!(asked(&jobs), [rt.state.seq()], "asked again, not wedged");
}

#[test]
fn a_pre_refresh_item_reply_never_repopulates_the_cleared_cache() {
    let mut rt = vault();
    let other = rt
        .state
        .items
        .iter()
        .find(|i| Some(&i.id) != rt.state.selected.as_ref())
        .cloned()
        .unwrap();
    rt.update(|s, _| s.select(Some(other.id.clone())));
    let seq = rt.state.seq();

    // Another device updates the vault while `Get(seq)` is in flight.
    rt.update(|s, tx| {
        s.apply(Done::Changed(Change::Items { vault: "v1".into() }), tx);
    });
    assert!(rt.state.cache.is_empty());

    // The in-flight pre-refresh `Get(seq)` lands before the new list: it shows
    // for now, but must not re-enter the cleared cache.
    rt.update(|s, tx| {
        s.apply(
            Done::Item {
                seq,
                result: Ok(Values::new(other.clone())),
            },
            tx,
        );
    });
    assert!(!rt.state.cache.contains(&other.id));
}

#[test]
fn reveal_on_a_cached_page_reports_only_once_its_values_land() {
    use crate::daemon::{Daemon, Job};
    use deadbolt_proto::daemon::AppAction;

    let mut rt = vault();
    let (daemon, jobs, _) = Daemon::scripted();
    rt.state.daemon = daemon;
    let first = rt.state.detail.clone().unwrap();
    let second_head = rt
        .state
        .items
        .iter()
        .find(|i| i.id != first.id)
        .unwrap()
        .clone();
    let mut second = first.clone();
    second.id = second_head.id.clone();
    second.label = second_head.label;
    rt.state.cache.insert(&first, None, 0.0);
    rt.state.cache.insert(&second, None, 0.0);

    // Move to a cached page (`detail` is None) and press Show, then move away
    // before its values arrive: nothing was ever revealed, so nothing is reported.
    rt.update(|s, _| {
        s.select(Some(second.id.clone()));
        s.toggle_reveal("password");
        s.select(Some(first.id.clone()));
    });
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::Report { .. })),
        "leaving before values land reports no reveal"
    );

    // Staying until the values land reports the reveal once they are actually here.
    rt.update(|s, _| {
        s.select(Some(second.id.clone()));
        s.toggle_reveal("password");
    });
    let sent: Vec<Job> = jobs.try_iter().collect();
    assert!(!sent.iter().any(|j| matches!(j, Job::Report { .. })));
    assert!(
        sent.iter()
            .any(|j| matches!(j, Job::Get { cached: false, .. }))
    );
    let seq = rt.state.seq();
    rt.update(|s, tx| {
        s.apply(
            Done::Item {
                seq,
                result: Ok(Values::new(second.clone())),
            },
            tx,
        );
    });
    let reports: Vec<_> = jobs
        .try_iter()
        .filter_map(|j| match j {
            Job::Report { action, field, .. } => Some((action, field)),
            _ => None,
        })
        .collect();
    assert_eq!(reports, [(AppAction::Reveal, "password".into())]);
}

#[test]
fn submit_unlock_is_gated_while_touch_id_is_in_flight() {
    use crate::daemon::{Daemon, Failure, Job};
    use deadbolt_proto::daemon::ErrorCode;

    let mut rt = main("locked-touch-id");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    let locked_status = rt.state.status.clone().unwrap();

    rt.update(|s, _| {
        s.unlock_touch_id();
        s.passphrase.replace_text("my-secret-passphrase");
    });
    assert!(rt.state.touch_id_unlocking);
    assert!(rt.state.busy_unlocking());
    assert!(jobs.try_iter().any(|j| matches!(j, Job::UnlockBiometric)));

    // Submitting while Touch ID is in flight must neither queue Job::Unlock
    // behind the single-threaded worker nor consume the passphrase.
    rt.update(|s, _| s.submit_unlock());
    assert!(!rt.state.unlocking);
    assert_eq!(rt.state.passphrase.text, "my-secret-passphrase");
    assert!(
        !jobs.try_iter().any(|j| matches!(j, Job::Unlock(_))),
        "passphrase unlock must not queue behind Touch ID"
    );

    // Once Touch ID resolves/cancels, submitting the passphrase proceeds normally.
    rt.update(|s, tx| {
        s.apply(
            Done::UnlockedBiometric(Err((
                Failure {
                    code: Some(ErrorCode::Cancelled),
                    message: "cancelled".into(),
                },
                Some(Box::new(locked_status)),
            ))),
            tx,
        );
    });
    assert!(!rt.state.busy_unlocking());
    rt.update(|s, _| s.submit_unlock());
    assert!(rt.state.unlocking);
    assert!(rt.state.passphrase.text.is_empty());
    assert!(jobs.try_iter().any(|j| matches!(j, Job::Unlock(_))));
}

#[test]
fn on_ssh_generated_locked_error_transitions_to_locked() {
    use crate::daemon::{Daemon, Failure, Job};
    use deadbolt_proto::daemon::ErrorCode;

    let mut rt = main("vault");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;

    rt.update(|s, _| {
        s.new_item();
        s.choose_type("ssh");
        s.generate_ssh_key();
    });
    let seq = jobs
        .try_iter()
        .find_map(|j| match j {
            Job::SshGenerate { seq, .. } => Some(seq),
            _ => None,
        })
        .expect("SshGenerate queued");
    rt.update(|s, tx| {
        s.apply(
            Done::SshGenerated {
                seq,
                result: Err(Failure {
                    code: Some(ErrorCode::Locked),
                    message: "locked".into(),
                }),
            },
            tx,
        );
    });
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(rt.state.edit.form.is_none());
}

#[test]
fn on_generated_error_targets_active_generated_field_name() {
    use crate::daemon::{Daemon, Failure, Job};

    let mut rt = main("vault");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;

    // Open an SSH item form in fixing mode so `generates()` points to `passphrase`,
    // not `password`.
    rt.update(|s, _| {
        s.new_item();
        s.choose_type("ssh");
        let form = s.edit.form.as_mut().unwrap();
        form.fixing = true;
        assert_eq!(
            form.generates().map(|i| form.fields[i].name.as_str()),
            Some("passphrase")
        );
        s.generate();
    });
    let seq = jobs
        .try_iter()
        .find_map(|j| match j {
            Job::Generate { seq, .. } => Some(seq),
            _ => None,
        })
        .expect("Generate queued");
    rt.update(|s, tx| {
        s.apply(
            Done::Generated {
                seq,
                result: Err(Failure::new("generator unavailable")),
            },
            tx,
        );
    });
    let problem = rt
        .state
        .edit
        .form
        .as_ref()
        .unwrap()
        .problem
        .as_ref()
        .expect("generation error recorded");
    assert_eq!(problem.field.as_deref(), Some("passphrase"));
}

#[test]
fn ask_verifying_clears_on_lock_and_disconnect() {
    use crate::daemon::{Daemon, Failure};
    use deadbolt_proto::daemon::AskDecision;

    // Lock clears `ask.deciding` so `Esc` can still deny/dismiss while locked.
    let mut rt = panel("ask-remote-exact");
    let (daemon, _jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| {
        let ask = s.ask.as_mut().unwrap();
        ask.id = Some("ask-lock-test".into());
        ask.deciding = Some(AskDecision::AllowOnce);
    });
    assert!(rt.state.ask_verifying());
    rt.update(|s, tx| s.on_locked(tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert!(!rt.state.ask_verifying());
    assert_eq!(rt.state.ask.as_ref().and_then(|a| a.deciding), None);

    // Non-ask screens (even with a leftover deciding flag) never report verifying.
    rt.update(|s, _| {
        if let Some(ask) = &mut s.ask {
            ask.deciding = Some(AskDecision::AllowOnce);
        }
        s.screen = Screen::Connecting;
    });
    assert!(!rt.state.ask_verifying());

    // Disconnect (`fail`) clears `self.ask` completely.
    let mut rt = panel("ask-remote-exact");
    rt.update(|s, _| {
        let ask = s.ask.as_mut().unwrap();
        ask.id = Some("ask-fail-test".into());
        ask.deciding = Some(AskDecision::AllowOnce);
    });
    assert!(rt.state.ask_verifying());
    rt.update(|s, tx| s.apply(Done::Connected(Err(Failure::new("disconnected"))), tx));
    assert_eq!(rt.state.screen, Screen::Failed("disconnected".into()));
    assert!(rt.state.ask.is_none());
    assert!(!rt.state.ask_verifying());
}
