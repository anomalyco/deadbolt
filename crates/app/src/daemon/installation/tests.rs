use super::*;
use crate::daemon::{Daemon, Failure, Job};
use crate::model::{App, Screen};
use rune::Tx;
use std::os::unix::fs::{PermissionsExt, symlink};

fn bundle(path: &Path) {
    for name in [MAIN, HELPER] {
        let file = path.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "fixture").unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn bundle_helpers(path: &Path) {
    fs::write(path.join("Contents/Info.plist"), "invalid").unwrap();
    fs::copy(
        path.join(HELPER),
        path.join("Contents/Helpers/deadbolt-enclave"),
    )
    .unwrap();
}

fn fixture(root: &Path) -> Installation {
    let root = root.canonicalize().unwrap();
    let original = root.join("Old.app");
    bundle(&original);
    let mut app = Installation::from_helper(&original.join(HELPER)).unwrap();
    app.locations = vec![root.join("A.app"), root.join("B.app")];
    app
}

#[test]
fn intact_helper_leaves_ordinary_errors_alone_but_missing_helper_needs_repair() {
    let root = tempfile::tempdir().unwrap();
    let app = fixture(root.path());
    assert!(Installation::capture(Path::new("/opt/bin/deadbolt")).is_none());
    assert_eq!(app.diagnose(|_| true), None);
    assert!(Installation::capture(&app.original.join(HELPER)).is_none());
    fs::remove_file(app.original.join(HELPER)).unwrap();
    for failure in [
        Done::Connected(Err(Failure::new("spawn"))),
        Done::Unlocked(Err(Failure::new("locating"))),
        Done::UnlockedBiometric(Err((Failure::new("locating"), None))),
    ] {
        assert!(matches!(
            app.check(failure),
            Done::Installation(Recovery::Damaged)
        ));
    }
    let wrong = Failure {
        code: Some(deadbolt_proto::daemon::ErrorCode::WrongPassphrase),
        message: String::new(),
    };
    assert!(matches!(
        app.check(Done::Unlocked(Err(wrong))),
        Done::Unlocked(Err(_))
    ));
}

#[test]
fn a_move_requires_the_same_file_and_a_unique_verified_installation() {
    let root = tempfile::tempdir().unwrap();
    let app = fixture(root.path());
    let target = &app.locations[0];
    fs::rename(&app.original, target).unwrap();
    assert_eq!(
        app.diagnose(|_| true),
        Some(Recovery::Moved(target.clone()))
    );
    assert_eq!(app.diagnose(|_| false), Some(Recovery::Damaged));
    bundle_helpers(target);
    assert!(!verified(target));
    bundle(&app.locations[1]);
    assert_eq!(app.diagnose(|_| true), Some(Recovery::Ambiguous));
    fs::remove_dir_all(target).unwrap();
    assert_eq!(app.diagnose(|_| true), Some(Recovery::Missing));
    fs::remove_dir_all(&app.locations[1]).unwrap();
    assert_eq!(app.diagnose(|_| true), Some(Recovery::Missing));
    symlink(root.path(), target).unwrap();
    assert_eq!(app.diagnose(|_| true), Some(Recovery::Damaged));
}

#[test]
fn restart_rechecks_the_offer_and_only_quits_after_a_successful_launch() {
    let root = tempfile::tempdir().unwrap();
    let app = fixture(root.path());
    let target = app.locations[0].clone();
    fs::rename(&app.original, &target).unwrap();
    let (daemon, requests, _answers) = Daemon::scripted();
    let mut state = App::new(daemon);
    let mut tx = Tx::default();
    state.show(Screen::Locked);
    state.passphrase.paste("fixture");
    state.apply(Done::Installation(app.diagnose(|_| true).unwrap()), &mut tx);
    assert!(state.passphrase.text.is_empty());
    assert!(requests.try_recv().is_err());
    state.recover_installation();
    state.recover_installation();
    assert!(matches!(requests.try_recv(), Ok(Job::Restart(path)) if path == target));
    assert!(requests.try_recv().is_err());
    assert_eq!(state.screen, Screen::Installation(Recovery::Restarting));
    state.apply(app.restart(target.clone(), |_| true, |_| false), &mut tx);
    assert_eq!(
        state.screen,
        Screen::Installation(Recovery::Failed(target.clone()))
    );
    assert!(matches!(
        app.restart(target.clone(), |_| false, |_| panic!()),
        Done::Installation(Recovery::Damaged)
    ));
    assert!(matches!(
        app.restart(app.locations[1].clone(), |_| true, |_| panic!()),
        Done::Installation(Recovery::Missing)
    ));
    assert!(matches!(
        app.restart(target.clone(), |_| true, |p| p == target),
        Done::Restarted
    ));
    fs::remove_dir_all(&target).unwrap();
    assert!(matches!(
        app.restart(target, |_| true, |_| panic!()),
        Done::Installation(Recovery::Missing)
    ));
}

#[test]
fn only_the_signing_identifier_changes_for_the_helper() {
    let requirement =
        r#"identifier "anomaly.deadbolt" and info[name] = "anomaly.deadbolt" and notarized"#;
    assert_eq!(
        helper_requirement(requirement),
        r#"identifier "anomaly.deadbolt.cli" and info[name] = "anomaly.deadbolt""#
    );
    assert!(helper_requirement(REQUIREMENT).contains(r#"identifier "anomaly.deadbolt.cli""#));
}

#[test]
fn open_only_restores_the_startup_mode() {
    let app = "/Applications/Deadbolt.app";
    let args = |extra: &[&str]| {
        let extra = extra.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let open = open_command(Path::new(app), &extra);
        assert_eq!(open.get_program(), "/usr/bin/open");
        open.get_args().map(|s| s.to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(args(&[]), ["-n", app]);
    assert_eq!(
        args(&[
            "--unlock",
            "fixture",
            "--ask-host=1",
            "--panel-other",
            "deadbolt://item",
            "--dev"
        ]),
        ["-n", app]
    );
    assert_eq!(
        args(&["--panel", "--import", "fixture", "--panel"]),
        ["-n", "-a", app, "--args", "--panel"]
    );
    assert_eq!(
        args(&["--ask-host", "--dev", "deadbolt://item"]),
        ["-n", "-g", "-a", app, "--args", "--ask-host"]
    );
    assert_eq!(
        args(&["--ask-host", "--panel"]),
        ["-n", "-a", app, "--args", "--panel"]
    );
}

#[test]
fn stale_links_and_bad_copies_do_not_mask_a_verified_move() {
    let root = tempfile::tempdir().unwrap();
    let mut app = fixture(root.path());
    let target = app.locations[0].clone();
    let other = app.locations[1].clone();
    fs::rename(&app.original, &target).unwrap();
    let moved = Some(Recovery::Moved(target.clone()));
    let only_target = |p: &Path| {
        assert_eq!(
            p, target,
            "must not inspect a linked or non-directory bundle"
        );
        true
    };
    symlink(&app.original, &other).unwrap();
    assert_eq!(app.diagnose(only_target), moved);
    app.locations.reverse();
    assert!(matches!(
        app.restart(target.clone(), only_target, |p| p == target),
        Done::Restarted
    ));
    fs::remove_file(&other).unwrap();
    symlink(&target, &other).unwrap();
    assert_eq!(app.diagnose(only_target), moved);
    fs::remove_file(&other).unwrap();
    fs::write(&other, "not a directory").unwrap();
    assert_eq!(app.diagnose(only_target), moved);
    fs::remove_file(&other).unwrap();
    bundle(&other);
    assert_eq!(app.diagnose(|p| p == target), moved);
    assert_eq!(app.diagnose(|_| false), Some(Recovery::Damaged));
    assert_eq!(app.diagnose(|_| true), Some(Recovery::Ambiguous));
    fs::remove_dir_all(&other).unwrap();
    symlink(&target, &app.original).unwrap();
    assert_eq!(app.diagnose(only_target), moved);
    fs::remove_dir_all(target).unwrap();
    assert_eq!(app.diagnose(|_| panic!()), Some(Recovery::Damaged));
}

#[test]
fn a_linked_applications_directory_is_never_searched() {
    let root = tempfile::tempdir().unwrap();
    let mut app = fixture(root.path());
    let link = app.original.with_file_name("Applications");
    symlink(app.original.parent().unwrap(), &link).unwrap();
    fs::rename(&app.original, &app.locations[0]).unwrap();
    app.locations = vec![link.join("A.app")];
    assert_eq!(app.diagnose(|_| panic!()), Some(Recovery::Damaged));
}

#[test]
fn the_panel_ignores_repeat_restart_and_only_requests_quit_on_success() {
    use rune::{Env, Key, KeyEvent, Mods, Runtime, Shell};

    let (daemon, requests, answers) = Daemon::scripted();
    let mut rt = Runtime::new(
        App::panel(daemon),
        crate::panel::spec().view,
        crate::panel::SIZE,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.poll = crate::panel::spec().poll;
    rt.on_key = crate::panel::spec().on_key;
    let target = PathBuf::from("/Applications/Deadbolt.app");
    let enter = KeyEvent {
        key: Key::Enter,
        mods: Mods::default(),
    };
    answers
        .send(Done::Installation(Recovery::Moved(target.clone())))
        .unwrap();
    rt.frame(0.0);
    for _ in 0..2 {
        rt.key(enter.clone());
        rt.frame(1.0 / 60.0);
    }
    assert_eq!(rt.state.screen, Screen::Installation(Recovery::Restarting));
    assert!(matches!(requests.try_recv(), Ok(Job::Restart(path)) if path == target));
    assert!(requests.try_recv().is_err());
    answers
        .send(Done::Installation(Recovery::Failed(target.clone())))
        .unwrap();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.shell_request, None);
    rt.key(enter);
    rt.frame(1.0 / 60.0);
    assert!(matches!(requests.try_recv(), Ok(Job::Restart(path)) if path == target));
    answers.send(Done::Restarted).unwrap();
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.shell_request, Some(Shell::Quit));
}
