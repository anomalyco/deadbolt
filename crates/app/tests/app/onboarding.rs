//! First run, headless and offline: every onboarding state renders in both
//! appearances, the forms confirm in place, and the moment the vault is ready
//! moves the way docs/app.md says.

use deadbolt_app::daemon::{Done, Failure};
use deadbolt_app::model::{App, Screen};
use deadbolt_app::onboarding::worker::{Created, Progress, RecoveryKit, Stage, Worker};
use deadbolt_app::onboarding::{Flow, Step, moment};
use deadbolt_app::view::Severity;
use rune::clipboard::MemoryClipboard;
use rune::{Env, Key, KeyEvent, Mods, Runtime};

const FRAME: f64 = 1.0 / 60.0;

fn runtime(scene: &str, dark: bool) -> Runtime<App> {
    let app = rune::tooling::initial_state(&deadbolt_app::spec(), Some(scene));
    let mut rt = Runtime::new(
        app,
        deadbolt_app::view::app,
        (820.0, 540.0),
        Env {
            system_dark: dark,
            scale: 1.0,
        },
    );
    rt.poll = Some(|s, now, tx| s.poll(now, tx));
    rt.on_key = Some(|s, ev, tx| s.on_key(ev, tx));
    rt
}

fn settle(rt: &mut Runtime<App>, seconds: f64) {
    for _ in 0..(seconds / FRAME).round() as usize {
        rt.frame(FRAME);
    }
}

fn shows(rt: &Runtime<App>, s: &str) -> bool {
    rt.elements()
        .iter()
        .any(|e| e.text.as_deref().is_some_and(|t| t.contains(s)) && e.opacity > 0.99)
}

/// The innermost element keyed `key`.
fn find(rt: &Runtime<App>, key: &str) -> Option<rune::runtime::ElementInfo> {
    rt.elements()
        .into_iter()
        .rfind(|e| e.key.as_deref() == Some(key))
}

fn key(key: Key) -> KeyEvent {
    KeyEvent {
        key,
        mods: Mods::default(),
    }
}

/// Clicks the innermost element keyed `key` at its centre.
fn click(rt: &mut Runtime<App>, key: &str) {
    let e = find(rt, key).unwrap_or_else(|| panic!("{key} is on screen"));
    let (x, y) = (e.rect[0] + e.rect[2] / 2.0, e.rect[1] + e.rect[3] / 2.0);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    settle(rt, 0.4);
}

/// Types `text` into the focused field and lets hints fade in.
fn type_text(rt: &mut Runtime<App>, text: &str) {
    for c in text.chars() {
        rt.key(key(Key::Text(c.into())));
    }
    settle(rt, 0.4);
}

#[test]
fn every_state_renders_in_both_appearances() {
    let states: &[(&str, &[&str])] = &[
        (
            "welcome",
            &["Deadbolt", "Create a vault", "Join from another device"],
        ),
        ("welcome-set-up", &["holds no vault yet"]),
        (
            "create",
            &["Create a vault", "This device", "At least 8 characters."],
        ),
        ("create-typing", &["Fair.", "Doesn't match the passphrase."]),
        ("create-ready", &["Strong.", "Matches"]),
        ("create-shown", &["Strong.", "Matches"]),
        ("create-invalid", &["Too short", "Use a-z, 0-9"]),
        ("create-failed", &["Couldn’t create the vault"]),
        (
            "creating",
            &["Creating your vault", "Protecting your passphrase"],
        ),
        (
            "recovery",
            &[
                "Save your recovery kit",
                "bring your vault back",
                "personal",
                "b3f9c21a",
                "Copy recovery words",
                "I have saved these 24 words somewhere safe",
                "I’ve saved these words",
                "abandon",
                "aerobic",
            ],
        ),
        ("join", &["Join from another device", "Continue"]),
        (
            "pairing",
            &[
                "Joining personal",
                "Receiving it from studio.",
                "Getting the vault",
                "Cancel",
            ],
        ),
        (
            "code",
            &[
                "Approve from your other device",
                "violin garden tiger lamp zoo",
                "deadbolt approve violin-garden-tiger-lamp-zoo",
                "Copy command",
                "On a device with your vault, run:",
            ],
        ),
        ("join-wrong-code", &["Someone tried a wrong code"]),
        ("join-cancelled", &["Join cancelled"]),
        ("join-failed", &["Couldn’t join"]),
        (
            "empty",
            &["personal is empty", "Drop an export here", "Choose File…"],
        ),
        (
            "import-preview",
            &[
                "Import from 1Password",
                "214 new logins · 3 cards · 12 secure notes · 2 SSH keys · 1 identity",
            ],
        ),
        (
            "import-nothing-new",
            &["Everything in this export is already in personal", "Done"],
        ),
        (
            "import-updates",
            &[
                "4 new logins",
                "4 changed since the last import",
                "228 already in Deadbolt",
                "Import 4, update 4",
            ],
        ),
        (
            "import-error",
            &["Passwords.json isn't an export Deadbolt can read"],
        ),
        ("locked", &["Deadbolt", "Locked"]),
    ];
    for dark in [true, false] {
        for (scene, texts) in states {
            let mut rt = runtime(scene, dark);
            settle(&mut rt, 0.1);
            for t in *texts {
                assert!(shows(&rt, t), "{scene} (dark {dark}) shows {t:?}");
            }
        }
    }
}

#[test]
fn the_code_shows_large_and_the_copy_is_the_whole_command() {
    let mut rt = runtime("code", true);
    settle(&mut rt, 0.1);
    let code = find(&rt, "code").expect("the code");
    assert!(code.rect[3] >= 30.0, "large: {:?}", code.rect);
    rt.update(|s, tx| s.copy_code(tx));
    rt.frame(FRAME);
    assert!(shows(&rt, "Copied"));
}

/// The other device pairs while the code shows: the code goes, the moment
/// names who it came from, then the vault opens.
#[test]
fn pairing_while_the_code_shows_opens_the_vault() {
    let mut rt = runtime("joining", true);
    settle(&mut rt, 0.5);
    assert!(rt.state.onboarding.code.is_none(), "wiped once paired");
    settle(&mut rt, 0.6);
    assert!(matches!(rt.state.onboarding.step, Step::Done { .. }));
    assert!(shows(&rt, "Joined personal") && shows(&rt, "Synced from studio"));
}

/// The other device pairs: its code is wiped and the step still says Code
/// until the vault lands. The window says what's happening, with a way out,
/// rather than going blank with no title and no Cancel.
#[test]
fn a_pairing_in_progress_shows_its_card_and_a_way_out() {
    use deadbolt_proto::daemon::DeviceInfo;
    let mut rt = runtime("code", true);
    rt.update(|s, _| {
        s.onboarding.worker = Worker::scripted(vec![(
            0.1,
            Progress::Paired {
                vault: "personal".into(),
                inviter: DeviceInfo {
                    id: "5f0c9a2e".into(),
                    name: Some("studio".into()),
                    this: false,
                    connected: true,
                    last_seen: None,
                },
            },
        )]);
    });
    // Past the pairing event at 0.1 s and the card's fade in.
    settle(&mut rt, 0.8);
    let o = &rt.state.onboarding;
    assert_eq!(o.step, Step::Code, "the vault hasn't landed yet");
    assert!(o.code.is_none(), "the code is wiped once paired");
    assert_eq!(
        o.pairing.as_ref().map(|p| p.vault.as_str()),
        Some("personal")
    );
    assert!(shows(&rt, "Joining personal"));
    assert!(shows(&rt, "Receiving it from studio."));
    assert!(find(&rt, "panel").is_some(), "the card is drawn");
    assert_eq!(
        find(&rt, "back").and_then(|e| e.label),
        Some("Cancel".into()),
        "the way out is still there"
    );
    assert!(
        !shows(&rt, "Approve from your other device"),
        "the code's step is gone"
    );

    // Esc still hangs up the join while the vault is on its way; the join's
    // own reply then says so.
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    rt.update(|s, _| {
        s.onboarding.worker =
            Worker::scripted(vec![(0.0, Progress::Joined(Err(failure("cancelled"))))]);
    });
    settle(&mut rt, 0.4);
    let notice = rt
        .state
        .onboarding
        .notice
        .as_ref()
        .expect("the cancelled join says so");
    assert_eq!(notice.severity, Severity::Neutral);
    assert_eq!(notice.title, "Join cancelled");
}

/// A join that reaches the code step with nothing to show has nothing to
/// hang up: Cancel and Esc go straight back to the join form.
#[test]
fn cancelling_a_code_step_with_nothing_to_show_goes_back_at_once() {
    let mut rt = runtime("code", true);
    rt.update(|s, _| s.onboarding.code = None);
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.onboarding.step, Step::Code);
    assert!(shows(&rt, "Getting ready to pair"));

    click(&mut rt, "back");
    assert_eq!(rt.state.onboarding.step, Step::Join);
    assert!(!rt.state.onboarding.stopping());
    assert!(!shows(&rt, "Getting ready to pair"));
    assert!(
        shows(&rt, "Join from another device"),
        "the join form is back"
    );

    // Esc is the same way out.
    let mut rt = runtime("code", true);
    rt.update(|s, _| s.onboarding.code = None);
    rt.frame(FRAME);
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.step, Step::Join);
    assert!(!rt.state.onboarding.stopping());
}

#[test]
fn the_create_form_confirms_in_place() {
    let mut rt = runtime("create", true);
    settle(&mut rt, 0.1);
    // Focus starts in the passphrase.
    type_text(&mut rt, "hunter22");
    assert!(shows(&rt, "Weak."));
    type_text(&mut rt, " correct horse");
    assert!(shows(&rt, "Strong."));
    assert!(
        !rt.elements()
            .iter()
            .any(|e| e.text.as_deref().is_some_and(|t| t.contains("hunter"))),
        "the passphrase never shows"
    );
    // Enter moves on to the repeat, which stays quiet while it's a prefix.
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    type_text(&mut rt, "hunter");
    assert!(shows(&rt, "Type it again"));
    type_text(&mut rt, "X");
    assert!(shows(&rt, "Doesn't match"));
    rt.key(key(Key::Backspace));
    type_text(&mut rt, "22 correct horse");
    assert_eq!(rt.state.onboarding.repeat.text, "hunter22 correct horse");
    assert!(shows(&rt, "Matches"));

    // A bad vault name stops the submit and says why, in place.
    rt.update(|s, _| s.onboarding.vault = rune::TextEdit::new("My Vault"));
    rt.update(|s, _| s.submit_create());
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.onboarding.step, Step::Create);
    assert!(shows(&rt, "Use a-z, 0-9"));
    assert!(
        rt.state.onboarding.vault.focused,
        "focus goes to the problem"
    );

    // Escape goes back and forgets the passphrase.
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    assert!(rt.state.onboarding.passphrase.text.is_empty());
}

#[test]
fn an_eye_shows_and_hides_its_own_passphrase() {
    let mut rt = runtime("create-ready", true);
    settle(&mut rt, 0.4);
    let eye = |rt: &Runtime<App>, field: &str| {
        rt.elements()
            .into_iter()
            .rfind(|e| e.key.as_deref() == Some("reveal") && e.path.contains(field))
            .unwrap_or_else(|| panic!("{field}'s eye is on screen"))
    };
    let press = |rt: &mut Runtime<App>, field: &str| {
        let e = eye(rt, field);
        let (x, y) = (e.rect[0] + e.rect[2] / 2.0, e.rect[1] + e.rect[3] / 2.0);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        settle(rt, 0.2);
    };

    press(&mut rt, "passphrase-input");
    let o = &rt.state.onboarding;
    assert!(o.passphrase_shown, "a click shows it, and it stays shown");
    assert!(!o.repeat_shown, "each eye shows only its own field");
    assert_eq!(
        eye(&rt, "passphrase-input").label.as_deref(),
        Some("Hide passphrase")
    );

    press(&mut rt, "repeat-input");
    assert!(rt.state.onboarding.repeat_shown);
    assert!(rt.state.onboarding.passphrase_shown);

    press(&mut rt, "passphrase-input");
    assert!(
        !rt.state.onboarding.passphrase_shown,
        "a second click hides it"
    );

    // From the keyboard: Tab from the repeat field lands on its eye, and
    // Space turns it off.
    rt.update(|s, _| s.onboarding.repeat.focused = true);
    settle(&mut rt, 0.1);
    rt.key(key(Key::Tab));
    settle(&mut rt, 0.1);
    assert!(
        eye(&rt, "repeat-input").focused,
        "Tab reaches the repeat field's eye"
    );
    rt.key(key(Key::Text(" ".into())));
    settle(&mut rt, 0.2);
    assert!(!rt.state.onboarding.repeat_shown);
    assert_eq!(rt.state.onboarding.step, Step::Create);

    // Going back forgets both.
    rt.update(|s, _| {
        s.onboarding.passphrase_shown = true;
        s.onboarding.passphrase.focused = true;
    });
    rt.frame(FRAME);
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    assert!(!rt.state.onboarding.passphrase_shown);
}

/// Creation hands the daemon's 24 words to a save step; nothing opens the
/// vault until they're saved, and saving wipes them from the step.
#[test]
fn a_created_vault_holds_its_recovery_words_until_they_are_saved() {
    const WORDS: &str = "abandon ability able about above absent absorb abstract absurd \
                         abuse access accident across act action actor adapt add address \
                         admit adult advance advice aerobic";
    let mut rt = runtime("welcome", true);
    let clip = rune::clipboard::memory();
    rt.use_clipboard(&clip);
    rt.update(|s, _| {
        s.onboarding.device_ready = true;
        s.onboarding.worker = Worker::scripted(vec![(
            0.1,
            Progress::Created(Ok(Created {
                vault: deadbolt_proto::daemon::VaultInfo {
                    id: "b3f9c21a1d4e".into(),
                    name: "personal".into(),
                    default: true,
                    members: 1,
                    member: true,
                    error: None,
                },
                kit: Some(RecoveryKit::new(WORDS)),
            })),
        )]);
    });
    // The moment plays first, then the words wait for as long as it takes.
    settle(&mut rt, moment::OPEN + 0.6);
    let Step::Recovery(recovery) = &rt.state.onboarding.step else {
        panic!(
            "the words show before the vault opens: {:?}",
            rt.state.onboarding.step
        );
    };
    assert_eq!(recovery.vault, "personal");
    assert_eq!(recovery.id, "b3f9c21a");
    assert_eq!(recovery.words(), WORDS.split(' ').collect::<Vec<_>>());
    assert!(shows(&rt, "Save your recovery kit"));
    assert!(shows(&rt, "Deadbolt won’t show them again"));
    for n in 1..=24 {
        let word = find(&rt, &format!("word-{n}")).unwrap_or_else(|| panic!("word {n} shows"));
        assert!(word.opacity > 0.99, "word {n} is visible");
        let number = find(&rt, &format!("number-{n}")).expect("every word is numbered");
        assert_eq!(number.text.as_deref(), Some(format!("{n:>2}").as_str()));
    }

    // Escape can't go back: the vault exists and these words show once.
    rt.key(key(Key::Escape));
    rt.frame(FRAME);
    assert!(matches!(rt.state.onboarding.step, Step::Recovery(_)));

    // Both actions sit in the panel, and the copy's check never shifts its
    // neighbour.
    let panel = find(&rt, "panel").expect("the step's panel").rect;
    let save = find(&rt, "save-recovery").expect("the save button").rect;
    assert!(
        save[0] >= panel[0] && save[0] + save[2] <= panel[0] + panel[2] + 0.5,
        "the actions stay inside the panel: {save:?} in {panel:?}"
    );
    // A stray click on the save button can't end the one chance to write the
    // words down: nothing happens until the box is ticked.
    click(&mut rt, "save-recovery");
    assert!(
        matches!(rt.state.onboarding.step, Step::Recovery(_)),
        "the words stay until they're said to be saved"
    );
    assert!(shows(&rt, "abandon"));

    // Copying puts all 24 words on the clipboard, and the label counts the
    // clipboard's clear down for as long as they're on it.
    click(&mut rt, "copy-recovery");
    assert_eq!(board(&clip).as_deref(), Some(WORDS));
    assert!(shows(&rt, "Copied · clears in 5:00"));
    assert_eq!(
        find(&rt, "save-recovery").expect("the save button").rect,
        save,
        "the countdown doesn't move the button beside it"
    );
    settle(&mut rt, 2.0);
    assert!(
        shows(&rt, "clears in 4:5"),
        "the countdown keeps running past the old 1.6 s check"
    );

    // Ticking the box, then saving, opens the vault and drops the step.
    click(&mut rt, "save-confirm");
    click(&mut rt, "save-recovery");
    assert_eq!(rt.state.screen, Screen::Vault);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    assert!(!shows(&rt, "Save your recovery kit"));
    assert!(!shows(&rt, "abandon"));
    assert!(rt.state.onboarding.copied_kit.is_none(), "no copy is held");
    assert_eq!(
        board(&clip),
        None,
        "the copied words leave the clipboard with the step"
    );
}

#[test]
fn enter_in_name_fields_keeps_a_single_focused_field_and_submits_when_ready() {
    let focused = |rt: &Runtime<App>| {
        let o = &rt.state.onboarding;
        [
            ("device", o.device.focused),
            ("vault", o.vault.focused),
            ("passphrase", o.passphrase.focused),
            ("repeat", o.repeat.focused),
        ]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect::<Vec<_>>()
    };
    let mut rt = runtime("create", true);
    rt.update(|s, _| {
        s.onboarding.blur();
        s.onboarding.device.focused = true;
    });
    rt.frame(FRAME);
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert_eq!(focused(&rt), ["passphrase"]);

    rt.update(|s, _| {
        s.onboarding.blur();
        s.onboarding.vault.focused = true;
    });
    rt.frame(FRAME);
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert_eq!(focused(&rt), ["passphrase"]);

    let mut rt = runtime("create-ready", true);
    rt.update(|s, _| {
        s.onboarding.blur();
        s.onboarding.vault = rune::TextEdit::new("work");
        s.onboarding.vault.focused = true;
    });
    rt.frame(FRAME);
    rt.key(key(Key::Enter));
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.step, Step::Working(Flow::Create));
}

/// The computer's name is looked up off the main thread: a form opened
/// before it lands keeps the placeholder, then fills in place, and a name
/// the person typed meanwhile stays theirs.
#[test]
fn the_device_name_arrives_later_without_moving_the_field() {
    // A fresh welcome screen: no name yet, and it lands `at` seconds in.
    let fresh = |at: f64| {
        let mut rt = runtime("welcome", true);
        rt.update(move |s, _| {
            s.onboarding.device = rune::TextEdit::new("");
            s.onboarding.worker =
                Worker::scripted(vec![(at, Progress::DeviceName("Alex's Mac".into()))]);
        });
        rt
    };
    let rect = |rt: &Runtime<App>| find(rt, "device-input").expect("the device field").rect;

    let mut rt = fresh(0.5);
    rt.update(|s, _| s.choose(Flow::Create));
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.onboarding.device.text, "", "nothing yet");
    let before = rect(&rt);
    settle(&mut rt, 0.5);
    assert_eq!(rt.state.onboarding.device.text, "Alex's Mac");
    assert_eq!(rect(&rt), before, "the field holds still");

    let mut rt = fresh(0.5);
    rt.update(|s, _| s.choose(Flow::Join));
    rt.update(|s, _| {
        s.onboarding.blur();
        s.onboarding.device.focused = true;
    });
    rt.frame(FRAME);
    type_text(&mut rt, "Work laptop");
    settle(&mut rt, 0.5);
    assert_eq!(rt.state.onboarding.device.text, "Work laptop");

    // Typed, then cleared: still theirs.
    let mut rt = fresh(0.5);
    rt.update(|s, _| s.choose(Flow::Create));
    rt.update(|s, _| {
        s.onboarding.blur();
        s.onboarding.device.focused = true;
    });
    rt.frame(FRAME);
    type_text(&mut rt, "x");
    rt.key(key(Key::Backspace));
    settle(&mut rt, 0.5);
    assert_eq!(rt.state.onboarding.device.text, "");

    // Landed while the welcome screen showed: the form opens with it.
    let mut rt = fresh(0.0);
    settle(&mut rt, 0.1);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    rt.update(|s, _| s.choose(Flow::Create));
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.device.text, "Alex's Mac");
}

/// ⇧⌘Space in a field opens the quick panel; it never types a space, not
/// into a plain field and not, unseen, into a passphrase.
#[test]
fn the_panel_shortcut_types_nothing() {
    let shortcut = KeyEvent {
        key: Key::Text(" ".into()),
        mods: Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        },
    };
    let mut rt = runtime("create", true);
    settle(&mut rt, 0.1);
    type_text(&mut rt, "hunter22");
    rt.key(shortcut.clone());
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.passphrase.text, "hunter22");

    rt.update(|s, _| {
        s.onboarding.passphrase.focused = false;
        s.onboarding.vault.focused = true;
    });
    rt.frame(FRAME);
    let before = rt.state.onboarding.vault.text.clone();
    rt.key(shortcut);
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.vault.text, before);
}

#[test]
fn the_moment_throws_the_bolt_lights_the_strike_and_lets_it_cool() {
    // "creating" reports the vault created at 1.2 s.
    let created = 1.2;
    let mut rt = runtime("creating", true);
    let mut t = 0.0;
    let mut bolt = Vec::new();
    let mut glow = Vec::new();
    while t < created + moment::OPEN + 0.5 {
        rt.frame(FRAME);
        t += FRAME;
        if let (Some(b), Some(g)) = (find(&rt, "throw"), find(&rt, "glow")) {
            bolt.push((t, b.rect[0]));
            glow.push((t, g.opacity));
        }
    }
    let x = |at: f64| {
        bolt.iter()
            .find(|(t, _)| *t >= at)
            .map(|(_, x)| *x)
            .unwrap()
    };
    let (back, thrown) = (x(created - 0.1), x(created + 1.0));
    assert!(thrown > back + 20.0, "the bolt throws ({back} -> {thrown})");
    // It travels: a frame in, it's on its way, not there.
    let early = x(created + 2.0 * FRAME);
    assert!(back < early && early < thrown, "travels ({early})");
    // The one flourish: it seats past its rest by under a point, then settles.
    let peak = bolt
        .iter()
        .filter(|(t, _)| *t < created + moment::OPEN)
        .map(|(_, x)| *x)
        .fold(f32::MIN, f32::max);
    assert!(
        peak > thrown + 0.2 && peak - thrown < 1.5,
        "overshoot {}",
        peak - thrown
    );

    // The glow is dark until contact, lights, then cools without a cut.
    let lit = glow.iter().map(|(_, o)| *o).fold(0.0, f32::max);
    assert!(lit > 0.9, "the strike lights ({lit})");
    let before: f32 = glow
        .iter()
        .filter(|(t, _)| *t < created + moment::CONTACT - FRAME)
        .map(|(_, o)| *o)
        .fold(0.0, f32::max);
    assert!(before < 0.01, "no light before contact ({before})");
    let after: Vec<f32> = glow
        .iter()
        .filter(|(t, _)| *t > created + moment::COOL + 2.0 * FRAME)
        .map(|(_, o)| *o)
        .collect();
    for w in after.windows(2) {
        assert!(w[1] <= w[0] + 1e-4, "cooling never brightens");
        assert!(
            w[0] - w[1] < 0.12,
            "cooling never cuts ({} -> {})",
            w[0],
            w[1]
        );
    }

    // The vault waits for its words: ticking the box and saving opens it.
    assert_eq!(rt.state.screen, Screen::Onboarding);
    assert!(matches!(rt.state.onboarding.step, Step::Recovery(_)));
    click(&mut rt, "save-confirm");
    click(&mut rt, "save-recovery");
    assert_eq!(rt.state.screen, Screen::Vault);
}

#[test]
fn joining_lands_in_the_vault() {
    let mut rt = runtime("joining", false);
    settle(&mut rt, 1.1);
    assert!(matches!(
        &rt.state.onboarding.step,
        Step::Done { flow: Flow::Join, from: Some(from), .. } if from == "studio"
    ));
    assert!(shows(&rt, "Synced from studio"));
    settle(&mut rt, moment::OPEN - 0.4);
    assert_eq!(rt.state.screen, Screen::Vault);
}

/// The daemon locking (sleep, screen lock, CLI) mid-create or mid-join
/// leaves the flow where it is: it finishes or fails on its own.
#[test]
fn a_lock_from_the_daemon_does_not_interrupt_a_create_or_join() {
    use deadbolt_proto::daemon::Change;
    let locked = {
        let mut st = runtime("locked", false).state.status.unwrap();
        st.device = None;
        st.vaults.clear();
        st.peers_online = 0;
        st.peers = 0;
        st
    };
    for scene in ["creating", "code", "joining"] {
        let mut rt = runtime(scene, false);
        rt.frame(FRAME);
        let step = format!("{:?}", rt.state.onboarding.step);
        rt.update(|s, tx| s.apply(Done::Changed(Change::Locked), tx));
        rt.update(|s, tx| s.apply(Done::Status(Some(locked.clone())), tx));
        rt.update(|s, tx| s.apply(Done::Changed(Change::Stopping), tx));
        rt.update(|s, tx| s.apply(Done::WatchLost, tx));
        rt.frame(FRAME);
        assert_eq!(rt.state.screen, Screen::Onboarding, "{scene}");
        assert_eq!(format!("{:?}", rt.state.onboarding.step), step, "{scene}");
    }
}

/// A lock, or a reply saying the store is locked, while a new vault's
/// recovery kit shows wipes the words with the rest.
#[test]
fn a_lock_wipes_the_recovery_kit_on_screen() {
    use deadbolt_proto::daemon::ErrorCode;
    let locked = || Failure {
        code: Some(ErrorCode::Locked),
        message: "locked".into(),
    };
    for done in [
        Done::Locked(Ok(())),
        Done::FileSaved {
            id: "doc-1".into(),
            title: "Document".into(),
            field: "file".into(),
            result: Err(locked()),
        },
    ] {
        let mut rt = runtime("recovery", true);
        rt.frame(FRAME);
        assert!(matches!(rt.state.onboarding.step, Step::Recovery(_)));
        rt.update(move |s, tx| s.apply(done, tx));
        settle(&mut rt, 0.4);
        assert_eq!(rt.state.onboarding.step, Step::Welcome);
        assert!(rt.state.onboarding.copied_kit.is_none());
        assert_eq!(rt.state.screen, Screen::Locked);
        assert!(!shows(&rt, "Save your recovery kit"));
        // Not a silent drop: the lock screen says the words went unsaved.
        assert!(rt.state.recovery_lost);
        assert!(shows(&rt, "Your recovery words weren’t saved"));
    }
}

#[test]
fn notices_say_how_serious_they_are() {
    for (scene, severity) in [
        ("join-cancelled", Severity::Neutral),
        ("join-wrong-code", Severity::Caution),
        ("join-failed", Severity::Danger),
    ] {
        let rt = runtime(scene, true);
        let notice = rt.state.onboarding.notice.as_ref().unwrap();
        assert_eq!(notice.severity, severity, "{scene}");
    }
}

#[test]
fn nothing_animates_on_first_paint() {
    for scene in ["welcome", "create", "code", "pairing", "creating"] {
        let mut rt = runtime(scene, true);
        rt.frame(0.0);
        for e in rt.elements() {
            assert!(
                !e.moving || e.loop_phase.is_some(),
                "{scene}: {:?} moves on the first frame",
                e.key
            );
        }
    }
}

fn board(clipboard: &MemoryClipboard) -> Option<String> {
    clipboard.text().map(|t| t.as_str().to_owned())
}

/// The code scene after "Copy command", with a clipboard the test can read.
fn code_copied() -> (Runtime<App>, MemoryClipboard) {
    let mut rt = runtime("code", true);
    let clipboard = rune::clipboard::memory();
    rt.use_clipboard(&clipboard);
    rt.frame(FRAME);
    rt.update(|s, tx| s.copy_code(tx));
    rt.frame(FRAME);
    assert_eq!(
        board(&clipboard).as_deref(),
        Some("deadbolt approve violin-garden-tiger-lamp-zoo"),
        "the whole command is on the clipboard"
    );
    (rt, clipboard)
}

fn failure(message: &str) -> Failure {
    Failure {
        code: None,
        message: message.into(),
    }
}

/// A click after idle stamps the clock before the poll catches up; "Copied"
/// must still last its whole time from the first frame.
#[test]
fn copied_command_survives_a_stale_clock() {
    let mut rt = runtime("empty", true);
    settle(&mut rt, 0.1);
    rt.update(|s, tx| {
        s.clock = 0.0;
        s.copy_command("deadbolt daemon", tx);
    });
    rt.frame(FRAME);
    assert!(
        rt.state
            .onboarding
            .copied_command
            .is_some_and(|(_, at)| at.is_some())
    );
    settle(&mut rt, 0.5);
    assert!(rt.state.onboarding.copied_command.is_some(), "still copied");
    settle(&mut rt, 1.5);
    assert!(rt.state.onboarding.copied_command.is_none(), "then lapses");
}

#[test]
fn a_copied_code_leaves_the_clipboard_with_the_screen() {
    // Closing the window.
    let (mut rt, clip) = code_copied();
    rt.update(|s, tx| s.close(tx));
    assert_eq!(board(&clip), None, "close clears it");
    assert!(rt.state.onboarding.code.is_none());

    // The daemon stopping, which leaves onboarding for the failed screen.
    let (mut rt, clip) = code_copied();
    rt.update(|s, tx| s.apply(Done::Status(None), tx));
    assert!(matches!(rt.state.screen, Screen::Failed(_)));
    assert_eq!(board(&clip), None, "leaving clears it");

    // The code expiring, which ends the join.
    let (mut rt, clip) = code_copied();
    rt.state.onboarding.worker = Worker::scripted(vec![(
        0.0,
        Progress::Joined(Err(failure("the code expired"))),
    )]);
    rt.frame(FRAME);
    assert_eq!(rt.state.onboarding.step, Step::Join);
    assert_eq!(board(&clip), None, "the end of the join clears it");

    // Something the person copied since stays, and the button stops saying
    // the code is copied.
    let (mut rt, clip) = code_copied();
    clip.set_text("mine");
    rt.frame(FRAME);
    assert!(rt.state.onboarding.copied.is_none());
    rt.update(|s, tx| s.close(tx));
    assert_eq!(board(&clip).as_deref(), Some("mine"));
}

#[test]
fn a_code_that_fails_to_copy_says_so() {
    let mut rt = runtime("code", true);
    let clip = rune::clipboard::memory();
    clip.fail_writes(Some("no pasteboard"));
    rt.use_clipboard(&clip);
    rt.frame(FRAME);
    rt.update(|s, tx| s.copy_code(tx));
    settle(&mut rt, 0.4);
    assert!(rt.state.onboarding.copied.is_none());
    assert!(shows(&rt, "Couldn’t copy") && shows(&rt, "no pasteboard"));
    assert!(!shows(&rt, "Copied"));
}

#[test]
fn cancelling_while_the_device_is_set_up_waits_for_it() {
    let mut rt = runtime("join", true);
    rt.update(|s, _| {
        let o = &mut s.onboarding;
        o.plan = vec![Stage::Protecting, Stage::MakingCode];
        o.stage = Some(Stage::Protecting);
        o.step = Step::Working(Flow::Join);
    });
    settle(&mut rt, 0.1);
    assert!(shows(&rt, "Cancel"));
    rt.key(key(Key::Escape));
    settle(&mut rt, 0.4);
    assert_eq!(rt.state.onboarding.step, Step::Working(Flow::Join));
    assert!(shows(&rt, "Stopping") && shows(&rt, "finishes setting up"));
    assert!(!shows(&rt, "Cancel"), "nothing more to cancel");

    // The setup finishes, then the join stops; the form knows the device is set up.
    rt.state.onboarding.worker = Worker::scripted(vec![
        (0.0, Progress::DeviceReady { set_up: true }),
        (0.0, Progress::Joined(Err(failure("cancelled")))),
    ]);
    settle(&mut rt, 0.4);
    let o = &rt.state.onboarding;
    assert_eq!(o.step, Step::Join);
    assert!(o.device_ready, "no passphrase asked again");
    let notice = o.notice.as_ref().unwrap();
    assert_eq!(notice.severity, Severity::Neutral);
    assert!(notice.body.contains("set up now"), "{notice:?}");
}

/// At the smallest window a tall step (Create with its hints and a notice)
/// keeps clear of the title bar band and Back, and scrolls to its button.
#[test]
fn a_tall_step_stays_under_the_title_bar_and_scrolls() {
    let mut rt = runtime("create-typing", true);
    rt.update(|s, _| {
        s.onboarding.notice = Some(deadbolt_app::view::Notice {
            severity: Severity::Danger,
            title: "Couldn’t create the vault".into(),
            body: "Connecting to the daemon: connection refused. Try again.".into(),
        })
    });
    rt.set_viewport((640.0, 420.0), 1.0);
    settle(&mut rt, 0.6);
    let rect = |rt: &Runtime<App>, key: &str| find(rt, key).unwrap().rect;
    let back = rect(&rt, "back");
    let panel = rect(&rt, "panel");
    assert!(
        panel[1] >= 48.0 && panel[1] >= back[1] + back[3],
        "the panel starts under the band: {panel:?}, Back {back:?}"
    );
    let submit = rect(&rt, "submit");
    assert!(
        submit[1] + submit[3] > 420.0,
        "the step is taller than the room: {submit:?}"
    );
    rt.wheel(320.0, 300.0, -600.0);
    settle(&mut rt, 0.4);
    let submit = rect(&rt, "submit");
    assert!(
        submit[1] + submit[3] <= 420.0,
        "scrolled to the button: {submit:?}"
    );
    assert_eq!(rect(&rt, "back"), back, "Back stays in the band");
}

#[test]
fn onboarding_progress_drops_stale_seq_wrong_screen_and_locked_recovery_kit() {
    const WORDS: &str = "abandon ability able about above absent absorb abstract absurd \
                         abuse access accident across act action actor adapt add address \
                         admit adult advance advice aerobic";
    let make_created = || Created {
        vault: deadbolt_proto::daemon::VaultInfo {
            id: "b3f9c21a1d4e".into(),
            name: "personal".into(),
            default: true,
            members: 1,
            member: true,
            error: None,
        },
        kit: Some(RecoveryKit::new(WORDS)),
    };
    let locked_status = || {
        let mut st = runtime("locked", false).state.status.unwrap();
        st.vaults.clear();
        st
    };

    // 1. Stale progress arriving while on Screen::Locked is dropped: no RecoveryKit retained, no screen hijack.
    let mut rt = runtime("creating", true);
    let stale_seq = rt.state.onboarding.seq();
    rt.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_ne!(rt.state.onboarding.seq(), stale_seq);
    rt.update(|s, _| {
        s.onboarding.worker = Worker::scripted_with_seq(
            stale_seq,
            vec![(0.0, Progress::Created(Ok(make_created())))],
        );
    });
    settle(&mut rt, moment::OPEN + 0.4);
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);

    // 2. Stale seq progress is dropped even after returning to Screen::Onboarding.
    let mut rt = runtime("creating", true);
    let old_seq = rt.state.onboarding.seq();
    rt.update(|s, tx| {
        s.apply(Done::Locked(Ok(())), tx);
        let mut unlocked_empty = locked_status();
        unlocked_empty.unlocked = true;
        s.apply(Done::Status(Some(unlocked_empty)), tx);
        s.onboarding.worker =
            Worker::scripted_with_seq(old_seq, vec![(0.0, Progress::Created(Ok(make_created())))]);
    });
    assert_eq!(rt.state.screen, Screen::Onboarding);
    assert_ne!(rt.state.onboarding.seq(), old_seq);
    settle(&mut rt, moment::OPEN + 0.4);
    assert_eq!(rt.state.screen, Screen::Onboarding);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);

    // 3. Created(Ok(kit)) arriving on Screen::Onboarding while status is locked
    //    must drop the RecoveryKit, note recovery_lost, and transition to Locked.
    let mut rt = runtime("creating", true);
    let seq = rt.state.onboarding.seq();
    rt.update(|s, tx| {
        s.apply(Done::Status(Some(locked_status())), tx);
        s.onboarding.worker =
            Worker::scripted_with_seq(seq, vec![(0.0, Progress::Created(Ok(make_created())))]);
    });
    assert_eq!(rt.state.screen, Screen::Onboarding);
    settle(&mut rt, 0.2);
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    assert!(rt.state.recovery_lost);

    // 3b. Locking while Step::Recovery shows (where forget_recovery resets step
    //     to Welcome before busy() runs) still clears stage, pairing, done_at, and phase.
    let mut rt = runtime("recovery", true);
    rt.update(|s, _| {
        s.onboarding.stage = Some(Stage::CreatingVault);
        s.onboarding.pairing = Some(deadbolt_app::onboarding::Pairing {
            vault: "personal".into(),
            inviter: "studio".into(),
        });
        s.onboarding.done_at = Some(1.0);
        s.onboarding.phase = 2;
    });
    rt.update(|s, tx| s.apply(Done::Locked(Ok(())), tx));
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
    assert_eq!(rt.state.onboarding.stage, None);
    assert_eq!(rt.state.onboarding.pairing, None);
    assert_eq!(rt.state.onboarding.done_at, None);
    assert_eq!(rt.state.onboarding.phase, 0);

    // 4. Joined(Ok(vault)) arriving while locked transitions to Locked, never Vault.
    let mut rt = runtime("joining", true);
    let seq = rt.state.onboarding.seq();
    rt.update(|s, tx| {
        s.apply(Done::Status(Some(locked_status())), tx);
        s.onboarding.worker = Worker::scripted_with_seq(
            seq,
            vec![(
                0.0,
                Progress::Joined(Ok(deadbolt_proto::daemon::VaultInfo {
                    id: "v-1".into(),
                    name: "personal".into(),
                    default: true,
                    members: 2,
                    member: true,
                    error: None,
                })),
            )],
        );
    });
    settle(&mut rt, moment::OPEN + 0.4);
    assert_eq!(rt.state.screen, Screen::Locked);
    assert_eq!(rt.state.onboarding.step, Step::Welcome);
}
