//! What the main controls say to assistive tech, headless and offline.

use deadbolt_app::model::App;
use deadbolt_app::panel;
use rune::{Env, Runtime};

fn runtime(spec: &rune::AppSpec<App>, size: (f32, f32), scene: &str) -> Runtime<App> {
    let app = rune::tooling::initial_state(spec, Some(scene));
    let mut rt = Runtime::new(
        app,
        spec.view,
        size,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(1.0 / 60.0);
    rt
}

/// (role, label) of every element with a label.
fn labels(rt: &Runtime<App>) -> Vec<(&'static str, String)> {
    rt.elements()
        .into_iter()
        .filter_map(|e| Some((e.role, e.label?)))
        .collect()
}

fn has(rt: &Runtime<App>, role: &str, label: &str) -> bool {
    labels(rt).iter().any(|(r, l)| *r == role && l == label)
}

#[test]
fn the_vault_names_its_controls() {
    let rt = runtime(&deadbolt_app::spec(), (820.0, 540.0), "copied");
    for (role, label) in [
        ("textbox", "Search items"),
        ("listbox", "Items"),
        ("option", "github.com, sam · login"),
        ("button", "Show password"),
        ("button", "Password copied"),
        ("button", "Copy username"),
        ("button", "Copy URL"),
        ("button", "Recently Deleted"),
        ("tab", "Items"),
        ("tab", "Devices"),
        ("tab", "Settings"),
    ] {
        assert!(
            has(&rt, role, label),
            "no {role} {label:?} in {:?}",
            labels(&rt)
        );
    }
}

#[test]
fn the_quick_panel_names_its_controls() {
    let rt = runtime(&panel::spec(), panel::SIZE, "empty");
    assert!(has(&rt, "textbox", "Search items"), "{:?}", labels(&rt));
    assert!(has(&rt, "listbox", "Items"), "{:?}", labels(&rt));
}

/// The lock screen's secure field says what it's for, in the main window and
/// the quick panel alike.
#[test]
fn the_lock_screen_names_its_passphrase_field() {
    for rt in [
        runtime(&deadbolt_app::spec(), (820.0, 540.0), "locked"),
        runtime(&panel::spec(), panel::SIZE, "locked"),
    ] {
        assert!(
            has(&rt, "textbox", "Passphrase"),
            "no Passphrase textbox in {:?}",
            labels(&rt)
        );
    }
}

#[test]
fn touch_id_controls_name_themselves() {
    let locked = runtime(&deadbolt_app::spec(), (820.0, 540.0), "locked-touch-id");
    assert!(
        has(&locked, "button", "Use Touch ID"),
        "{:?}",
        labels(&locked)
    );
    let settings = runtime(&deadbolt_app::spec(), (820.0, 540.0), "settings-touch-id");
    assert!(
        has(&settings, "button", "Quick unlock"),
        "{:?}",
        labels(&settings)
    );
    assert!(
        has(&settings, "button", "Ask for passphrase"),
        "{:?}",
        labels(&settings)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn moved_app_offers_restart_without_a_passphrase() {
    use deadbolt_app::daemon::{Daemon, Job};
    use rune::{Key, KeyEvent, Mods};

    let mut rt = runtime(&deadbolt_app::spec(), (640.0, 420.0), "moved");
    assert!(has(&rt, "button", "Restart Deadbolt"));
    assert!(!has(&rt, "textbox", "Passphrase"));
    let (daemon, requests, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.on_key = deadbolt_app::spec().on_key;
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::default(),
    });
    rt.frame(1.0 / 60.0);
    assert!(matches!(requests.try_recv(), Ok(Job::Restart(_))));
    let damaged = runtime(&deadbolt_app::spec(), (640.0, 420.0), "damaged");
    assert!(has(&damaged, "button", "Try again"));
    assert!(!has(&damaged, "button", "Restart Deadbolt"));
}
