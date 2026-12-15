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
