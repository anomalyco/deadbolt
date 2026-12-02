//! Deadbolt.app around an update of it: quit before its bundle is replaced,
//! and opened again after, as it was running.
//!
//! The app is found by its executable's path, `<bundle>/Contents/MacOS/
//! Deadbolt`, never by its bundle id: another copy of Deadbolt elsewhere on
//! the disk is left alone. Each process found is asked to quit as its Quit
//! menu does, so it clears what it copied and closes cleanly, and the
//! update waits for it to be gone: a bundle swapped under a process still on
//! its way out leaves Launch Services handing the reopen to that process,
//! and then no app at all. One that doesn't quit in time gets `SIGTERM`.
//! An app that ran only in the background for `deadbolt ask`
//! (`--ask-host`: no window, no Dock icon) comes back the same way, never
//! as a window in the user's face.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::app::ASK_HOST_FLAG;

/// The app's own executable in its bundle.
const EXECUTABLE: &str = "Contents/MacOS/Deadbolt";

/// How the app was running, to open it again the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RelaunchMode {
    /// With its windows: opened as from the Dock.
    App,
    /// Every instance was `deadbolt ask`'s background host: opened behind
    /// everything, with `--ask-host`.
    AskHost,
}

/// One running instance of the app: a process, and when it started, so its
/// pid is never taken for a later process's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RunningApp {
    pub pid: u32,
    pub start: (u64, u64),
    /// Started with `--ask-host`.
    pub ask_host: bool,
}

/// What the update asks of the machine about the app: the process table and
/// Launch Services, or a test's stand-ins.
pub(super) trait AppLifecycle {
    /// The processes running `bundle`'s own executable now.
    fn detect(&self, bundle: &Path) -> Vec<RunningApp>;
    /// Asks it to quit, as its Quit menu does: whether it could be asked.
    fn request_quit(&self, app: &RunningApp) -> bool;
    /// Whether that process still runs.
    fn alive(&self, app: &RunningApp) -> bool;
    /// `SIGTERM`, for one that didn't quit: whether it was sent.
    fn terminate(&self, app: &RunningApp) -> bool;
    /// Opens `bundle` as `mode` says.
    fn open(&self, bundle: &Path, mode: RelaunchMode) -> std::io::Result<()>;
}

/// How long each step may take.
pub(super) struct Waits {
    /// For the app to quit once asked.
    pub quit: Duration,
    /// For it to end after `SIGTERM`.
    pub terminate: Duration,
    /// Between looks at whether it has gone.
    pub poll: Duration,
}

const WAITS: Waits = Waits {
    quit: Duration::from_secs(3),
    terminate: Duration::from_secs(2),
    poll: Duration::from_millis(25),
};

/// Quits `bundle`'s app if it runs, runs `replace` (which stops the daemon,
/// puts the new bundle in place and starts the daemon again), then opens the
/// app again as it ran: whether `replace` worked or not, since a failed one
/// leaves the old app in place, and that one was running too.
pub(super) async fn around<T>(bundle: &Path, replace: impl Future<Output = T>) -> T {
    around_with(&System, &WAITS, bundle, replace).await
}

/// [`around`] for a Homebrew cask's upgrade, which replaces the Deadbolt.app
/// that `exe` (its helper) is in. Any other manager's upgrade just runs.
pub(super) async fn around_cask<T>(cask: bool, exe: &Path, upgrade: impl Future<Output = T>) -> T {
    match crate::app::bundle_of(exe).filter(|_| cask && cfg!(target_os = "macos")) {
        Some(bundle) => around(&bundle, upgrade).await,
        None => upgrade.await,
    }
}

async fn around_with<T>(
    life: &impl AppLifecycle,
    waits: &Waits,
    bundle: &Path,
    replace: impl Future<Output = T>,
) -> T {
    let relaunch = quit_before_replace(life, waits, bundle).await;
    let replaced = replace.await;
    if let Some(mode) = relaunch {
        reopen(life, bundle, mode);
    }
    replaced
}

/// Quits every running instance of `bundle`'s app and waits for each to be
/// gone. `None` when none ran; else how to open it again.
async fn quit_before_replace(
    life: &impl AppLifecycle,
    waits: &Waits,
    bundle: &Path,
) -> Option<RelaunchMode> {
    let running = life.detect(bundle);
    if running.is_empty() {
        return None;
    }
    let mode = match running.iter().all(|app| app.ask_host) {
        true => RelaunchMode::AskHost,
        false => RelaunchMode::App,
    };
    for app in &running {
        life.request_quit(app);
    }
    let mut left = wait_gone(life, running, waits.quit, waits.poll).await;
    if !left.is_empty() {
        for app in &left {
            life.terminate(app);
        }
        left = wait_gone(life, left, waits.terminate, waits.poll).await;
    }
    for app in &left {
        eprintln!(
            "warning: Deadbolt.app (pid {}) didn't quit; quit it and open Deadbolt again to run the new version",
            app.pid
        );
    }
    Some(mode)
}

/// Waits up to `limit` for `apps` to end: those that haven't.
async fn wait_gone(
    life: &impl AppLifecycle,
    mut apps: Vec<RunningApp>,
    limit: Duration,
    poll: Duration,
) -> Vec<RunningApp> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        apps.retain(|app| life.alive(app));
        if apps.is_empty() || tokio::time::Instant::now() >= deadline {
            return apps;
        }
        tokio::time::sleep(poll).await;
    }
}

/// Opens `bundle` again, if there is an app there to open: a swap that
/// failed badly may have taken it away.
fn reopen(life: &impl AppLifecycle, bundle: &Path, mode: RelaunchMode) {
    if !bundle.join(EXECUTABLE).is_file() {
        return;
    }
    if let Err(error) = life.open(bundle, mode) {
        eprintln!("warning: couldn't reopen {}: {error}", bundle.display());
    }
}

/// The real machine. Off macOS there is no Deadbolt.app: nothing runs.
struct System;

#[cfg(target_os = "macos")]
impl AppLifecycle for System {
    fn detect(&self, bundle: &Path) -> Vec<RunningApp> {
        use deadbolt_os::process;
        let Ok(executable) = bundle.join(EXECUTABLE).canonicalize() else {
            return Vec::new();
        };
        process::pids()
            .into_iter()
            .filter_map(|pid| {
                // Another user's process has no facts to read here, and isn't ours to quit.
                let info = process::bsd_info(pid).filter(|i| i.status != process::ZOMBIE)?;
                let path = Path::new(&process::path(pid)?).canonicalize().ok()?;
                (path == executable).then(|| RunningApp {
                    pid,
                    start: info.start,
                    ask_host: process::argv(pid)
                        .is_some_and(|argv| argv.iter().skip(1).any(|arg| arg == ASK_HOST_FLAG)),
                })
            })
            .collect()
    }

    fn request_quit(&self, app: &RunningApp) -> bool {
        deadbolt_os::process::request_quit_app(app.pid, app.start)
    }

    fn alive(&self, app: &RunningApp) -> bool {
        use deadbolt_os::process;
        // Gone, a zombie its parent has yet to reap, or its pid another process's.
        process::bsd_info(app.pid)
            .is_some_and(|i| i.status != process::ZOMBIE && i.start == app.start)
    }

    fn terminate(&self, app: &RunningApp) -> bool {
        deadbolt_os::process::terminate_pid(app.pid, app.start)
    }

    fn open(&self, bundle: &Path, mode: RelaunchMode) -> std::io::Result<()> {
        // By absolute path, so PATH can't swap it.
        let mut open = std::process::Command::new("/usr/bin/open");
        match mode {
            RelaunchMode::App => open.arg("-a").arg(bundle),
            // As `deadbolt ask` starts it (crate::app::spawn_ask_host): behind everything.
            RelaunchMode::AskHost => open
                .args(["-g", "-a"])
                .arg(bundle)
                .args(["--args", ASK_HOST_FLAG]),
        };
        let status = open.stdin(std::process::Stdio::null()).status()?;
        match status.success() {
            true => Ok(()),
            false => Err(std::io::Error::other(format!("open exited with {status}"))),
        }
    }
}

#[cfg(not(target_os = "macos"))]
impl AppLifecycle for System {
    fn detect(&self, _: &Path) -> Vec<RunningApp> {
        Vec::new()
    }

    fn request_quit(&self, _: &RunningApp) -> bool {
        false
    }

    fn alive(&self, _: &RunningApp) -> bool {
        false
    }

    fn terminate(&self, _: &RunningApp) -> bool {
        false
    }

    fn open(&self, _: &Path, _: RelaunchMode) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::*;

    const FAST: Waits = Waits {
        quit: Duration::from_millis(60),
        terminate: Duration::from_millis(60),
        poll: Duration::from_millis(2),
    };

    /// A machine of the test's own: which apps run from which bundle, how
    /// each takes being asked to quit, and everything that happened, in order.
    #[derive(Default)]
    struct Fake {
        running: Mutex<Vec<(PathBuf, RunningApp, Temper)>>,
        events: Mutex<Vec<String>>,
    }

    /// How an app takes being asked to end.
    #[derive(Clone, Copy, PartialEq)]
    enum Temper {
        /// Quits when asked.
        Quits,
        /// Ignores Quit; ends on `SIGTERM`.
        NeedsTerm,
        /// Ends for nothing.
        Stuck,
    }

    impl Fake {
        fn run(&self, bundle: &Path, pid: u32, ask_host: bool, temper: Temper) {
            let app = RunningApp {
                pid,
                start: (u64::from(pid), 0),
                ask_host,
            };
            self.running
                .lock()
                .unwrap()
                .push((bundle.to_path_buf(), app, temper));
        }

        fn say(&self, event: impl Into<String>) {
            self.events.lock().unwrap().push(event.into());
        }

        fn events(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }

        fn end(&self, pid: u32, by: Temper) {
            self.running
                .lock()
                .unwrap()
                .retain(|(_, app, temper)| app.pid != pid || *temper != by);
        }

        fn pids(&self) -> Vec<u32> {
            let running = self.running.lock().unwrap();
            running.iter().map(|(_, app, _)| app.pid).collect()
        }
    }

    impl AppLifecycle for Fake {
        fn detect(&self, bundle: &Path) -> Vec<RunningApp> {
            let running = self.running.lock().unwrap();
            running
                .iter()
                .filter(|(at, ..)| at == bundle)
                .map(|(_, app, _)| app.clone())
                .collect()
        }

        fn request_quit(&self, app: &RunningApp) -> bool {
            self.say(format!("quit:{}", app.pid));
            self.end(app.pid, Temper::Quits);
            true
        }

        fn alive(&self, app: &RunningApp) -> bool {
            let alive = self.pids().contains(&app.pid);
            if !alive {
                self.say(format!("gone:{}", app.pid));
            }
            alive
        }

        fn terminate(&self, app: &RunningApp) -> bool {
            self.say(format!("term:{}", app.pid));
            self.end(app.pid, Temper::NeedsTerm);
            true
        }

        fn open(&self, bundle: &Path, mode: RelaunchMode) -> std::io::Result<()> {
            let how = match mode {
                RelaunchMode::App => "app",
                RelaunchMode::AskHost => "ask-host",
            };
            self.say(format!(
                "reopen:{how}:{}",
                bundle.file_name().unwrap().to_string_lossy()
            ));
            Ok(())
        }
    }

    /// A bundle with an app's executable in it, in `dir`.
    fn bundle(dir: &Path, name: &str) -> PathBuf {
        let bundle = dir.join(name);
        std::fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        std::fs::write(bundle.join(EXECUTABLE), b"").unwrap();
        bundle
    }

    /// The update's own steps, as `replace` runs them.
    async fn swap(fake: &Fake, ok: bool) -> Result<(), &'static str> {
        fake.say("stop_daemon");
        fake.say("swap");
        fake.say("restart_daemon");
        ok.then_some(()).ok_or("the swap failed")
    }

    #[tokio::test]
    async fn the_app_is_gone_before_the_swap_and_back_after_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&app, 7, false, Temper::Quits);
        assert_eq!(
            around_with(&fake, &FAST, &app, swap(&fake, true)).await,
            Ok(())
        );
        assert_eq!(
            fake.events(),
            [
                "quit:7",
                "gone:7",
                "stop_daemon",
                "swap",
                "restart_daemon",
                "reopen:app:Deadbolt.app"
            ]
        );
    }

    #[tokio::test]
    async fn an_app_that_was_not_running_is_never_opened() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        assert_eq!(
            around_with(&fake, &FAST, &app, swap(&fake, true)).await,
            Ok(())
        );
        assert_eq!(fake.events(), ["stop_daemon", "swap", "restart_daemon"]);
    }

    /// `deadbolt ask`'s background host comes back in the background; with
    /// a window open too, the app comes back as an app.
    #[tokio::test]
    async fn it_comes_back_as_it_ran() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&app, 7, true, Temper::Quits);
        around_with(&fake, &FAST, &app, swap(&fake, true))
            .await
            .unwrap();
        assert_eq!(
            fake.events().last().unwrap(),
            "reopen:ask-host:Deadbolt.app"
        );

        let fake = Fake::default();
        fake.run(&app, 7, true, Temper::Quits);
        fake.run(&app, 8, false, Temper::Quits);
        around_with(&fake, &FAST, &app, swap(&fake, true))
            .await
            .unwrap();
        let events = fake.events();
        assert_eq!(&events[..2], ["quit:7", "quit:8"]);
        assert_eq!(events.last().unwrap(), "reopen:app:Deadbolt.app");
    }

    /// A swap that failed and rolled back leaves the old app, which ran: it
    /// is opened again. One that took the bundle away has nothing to open.
    #[tokio::test]
    async fn a_failed_swap_still_brings_the_app_back_if_there_is_one() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&app, 7, false, Temper::Quits);
        let failed = around_with(&fake, &FAST, &app, swap(&fake, false)).await;
        assert_eq!(failed, Err("the swap failed"));
        assert_eq!(fake.events().last().unwrap(), "reopen:app:Deadbolt.app");

        let fake = Fake::default();
        fake.run(&app, 7, false, Temper::Quits);
        let gone = around_with(&fake, &FAST, &app, async {
            std::fs::remove_dir_all(&app).unwrap();
            swap(&fake, false).await
        })
        .await;
        assert_eq!(gone, Err("the swap failed"));
        assert_eq!(fake.events().last().unwrap(), "restart_daemon");
    }

    #[tokio::test]
    async fn an_app_that_ignores_quit_is_terminated_before_the_swap() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&app, 7, false, Temper::NeedsTerm);
        around_with(&fake, &FAST, &app, swap(&fake, true))
            .await
            .unwrap();
        assert_eq!(
            fake.events(),
            [
                "quit:7",
                "term:7",
                "gone:7",
                "stop_daemon",
                "swap",
                "restart_daemon",
                "reopen:app:Deadbolt.app"
            ]
        );
    }

    /// One that ends for nothing holds the update for the two waits, never
    /// longer: the update goes on.
    #[tokio::test]
    async fn a_stuck_app_never_holds_the_update_for_long() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&app, 7, false, Temper::Stuck);
        let started = std::time::Instant::now();
        around_with(&fake, &FAST, &app, swap(&fake, true))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(&fake.events()[..3], ["quit:7", "term:7", "stop_daemon"]);
    }

    /// Another copy of Deadbolt, with the same bundle id, is another app.
    #[tokio::test]
    async fn only_the_bundle_being_replaced_is_quit() {
        let dir = tempfile::tempdir().unwrap();
        let app = bundle(dir.path(), "Deadbolt.app");
        let other = bundle(&dir.path().join("Other"), "Deadbolt.app");
        let fake = Fake::default();
        fake.run(&other, 9, false, Temper::Quits);
        around_with(&fake, &FAST, &app, swap(&fake, true))
            .await
            .unwrap();
        assert_eq!(fake.events(), ["stop_daemon", "swap", "restart_daemon"]);
        assert_eq!(fake.pids(), [9]);
    }

    /// Only a Homebrew cask's upgrade replaces an app; nothing else looks
    /// for one.
    #[tokio::test]
    async fn only_a_cask_upgrade_is_around_an_app() {
        let helper = Path::new("/nowhere/Deadbolt.app/Contents/Helpers/deadbolt");
        assert_eq!(around_cask(false, helper, async { 1 }).await, 1);
        assert_eq!(
            around_cask(true, Path::new("/opt/bin/deadbolt"), async { 2 }).await,
            2
        );
        // A cask's bundle with no app running: the upgrade runs, nothing opens.
        assert_eq!(around_cask(true, helper, async { 3 }).await, 3);
    }

    /// The real process table and signals, on a bundle of the test's own:
    /// its process is found by its path alone, with how it was started, and
    /// is gone before the swap. Nothing is opened but by the test's stand-in.
    #[cfg(target_os = "macos")]
    mod machine {
        use std::process::{Command, Stdio};

        use super::*;

        /// `SIGTERM`'s number, the same on every Unix Deadbolt runs on.
        const SIGTERM: i32 = 15;

        /// The real machine, but for `open`: recorded, never run.
        #[derive(Default)]
        struct Unopened(Mutex<Vec<(PathBuf, RelaunchMode)>>);

        impl AppLifecycle for Unopened {
            fn detect(&self, bundle: &Path) -> Vec<RunningApp> {
                System.detect(bundle)
            }

            fn request_quit(&self, app: &RunningApp) -> bool {
                System.request_quit(app)
            }

            fn alive(&self, app: &RunningApp) -> bool {
                System.alive(app)
            }

            fn terminate(&self, app: &RunningApp) -> bool {
                System.terminate(app)
            }

            fn open(&self, bundle: &Path, mode: RelaunchMode) -> std::io::Result<()> {
                self.0.lock().unwrap().push((bundle.to_path_buf(), mode));
                Ok(())
            }
        }

        /// Set for the copy of this test binary that stands in for the app.
        const STAND_IN: &str = "DEADBOLT_TEST_APP_STAND_IN";
        const STAND_IN_TEST: &str = "update::app::tests::machine::stands_in_for_the_app";

        /// Not a test of its own: run by [`start`] in a copy of this binary,
        /// it is the "app", idling until it is told to end.
        #[test]
        fn stands_in_for_the_app() {
            if std::env::var_os(STAND_IN).is_some() {
                std::thread::sleep(Duration::from_secs(60));
            }
        }

        /// A long-lived process whose executable is `bundle`'s: a copy of
        /// this test binary (macOS kills a copy of a system one), running
        /// the stand-in, with `args` after its own. They come after `--`,
        /// where the test harness takes them for names of tests to run.
        fn start(bundle: &Path, args: &[&str]) -> std::process::Child {
            let executable = bundle.join(EXECUTABLE);
            std::fs::remove_file(&executable).unwrap();
            std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
            let mut child = Command::new(&executable)
                .args(["--exact", STAND_IN_TEST, "--"])
                .args(args)
                .env(STAND_IN, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            // It is the copy once it has exec'd; until then, this test.
            let mut shown = false;
            for _ in 0..400 {
                shown = System
                    .detect(bundle)
                    .iter()
                    .any(|app| app.pid == child.id());
                if shown {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if !shown {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the copy never showed in the process table");
            }
            child
        }

        #[tokio::test]
        async fn a_real_process_is_found_by_its_bundle_and_gone_before_the_swap() {
            use std::os::unix::process::ExitStatusExt;
            let dir = tempfile::tempdir().unwrap();
            let app = bundle(dir.path(), "FakeDeadbolt.app");
            let other = bundle(&dir.path().join("Other"), "FakeDeadbolt.app");
            let mut host = start(&app, &[ASK_HOST_FLAG]);
            let mut bystander = start(&other, &[]);

            let found = System.detect(&app);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].pid, host.id());
            assert!(found[0].ask_host);
            assert!(!System.detect(&other)[0].ask_host);

            let life = Unopened::default();
            let waits = Waits {
                quit: Duration::from_millis(200),
                ..WAITS
            };
            let host_pid = host.id();
            let seen = around_with(&life, &waits, &app, async {
                // By now it has ended: no process runs the bundle's executable.
                System.detect(&app)
            })
            .await;
            assert_eq!(seen, []);
            // No app to ask (Launch Services never heard of it): `SIGTERM` ended it, and only it.
            assert_eq!(host.wait().unwrap().signal(), Some(SIGTERM));
            assert!(!System.alive(&found[0]), "pid {host_pid}");
            assert_eq!(bystander.try_wait().unwrap(), None);
            assert_eq!(
                *life.0.lock().unwrap(),
                [(app.clone(), RelaunchMode::AskHost)]
            );

            bystander.kill().unwrap();
            bystander.wait().unwrap();
        }
    }
}
