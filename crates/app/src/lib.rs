//! Deadbolt's desktop app: a thin Rune client of the running daemon, over
//! the same socket protocol as the CLI. See docs/app.md.

pub mod activity;
pub mod binary;
pub mod cache;
pub mod daemon;
pub mod devices;
pub mod edit;
mod enclave;
pub mod import;
pub mod install;
pub mod keys;
pub mod leave;
pub mod model;
pub mod onboarding;
pub mod palette;
pub mod panel;
mod scenes;
pub mod settings;
pub mod sheet;
pub mod shortcut;
pub mod ssh;
pub mod switcher;
pub mod trash;
pub mod vault;
pub mod view;
pub(crate) mod worker;

pub use scenes::{LOOPBACK_COST, MANY};
pub(crate) use scenes::{PANEL_SCENES, SCENES};

use deadbolt_client::Paths;
use deadbolt_client::telemetry::Span;
use rune::{AppSpec, KeyEvent, Tx, Waker};

use daemon::{Daemon, Job};
use model::App;
use onboarding::worker::Worker;

/// The Wayland app id and X11 `WM_CLASS`, which the desktop matches to
/// `deadbolt desktop install`'s entry of the same name.
pub const APP_ID: &str = "anomaly.deadbolt";

pub fn spec() -> AppSpec<App> {
    AppSpec {
        title: "Deadbolt",
        size: (820.0, 540.0),
        min_size: Some((640.0, 420.0)),
        init: || App::new(Daemon::offline()),
        view: view::app,
        scenes: SCENES,
        fonts: rune_theme_opencode::FONTS,
        families: rune_theme_opencode::FAMILIES,
        setup: Some(setup),
        poll: Some(|s, now, tx| s.poll(now, tx)),
        on_key: Some(|s: &mut App, ev: &KeyEvent, tx: &mut Tx| s.on_key(ev, tx)),
    }
}

/// Runs the app against this user's daemon and clipboard, unless `args`
/// (without the program name) ask for Rune's tooling (`--snap`, `--tree`, `--script`, `--scene`, …): those
/// runs get no daemon (and Rune keeps headless runs off the clipboard), so a
/// snapshot or tree dump can never hold real vault data.
///
/// Two windows: the main one (`--window main` for tooling) and the quick
/// panel (`--window panel`), which the global shortcut (⇧⌘Space unless
/// changed in Settings) or "Open Quick Panel" in the app and Dock menus
/// brings up (off macOS, the main window's hint). `--panel` starts with the
/// panel instead of the main window. Headless runs register the default
/// shortcut on the panel virtually, so a script's `{"shortcut": …}` and
/// `{"menu": …}` steps reach it without touching the desktop.
pub fn run(argv: Vec<String>) {
    // From here until the windows are built.
    let mut launch = Span::root("app.launch");
    rune::set_app_id(APP_ID);
    let args = rune::tooling::Args::parse_from(argv.clone());
    let (live, headless) = (is_live(&args), args.headless());
    // A scene run that asks what macOS draws around the panel's real window.
    #[cfg(all(target_os = "macos", debug_assertions))]
    if !live && !headless && panel::probe::requested().is_some() {
        return panel::probe::run(argv);
    }
    let extra = rune::extra_args();
    let reduced_motion = extra.iter().any(|a| a == "--reduced-motion");
    let panel_first = extra.iter().any(|a| a == panel::window::FLAG);
    let ask_host = extra.iter().any(|a| a == panel::window::ASK_HOST_FLAG);
    launch.set("live", live);
    launch.set("headless", headless);
    launch.set("panel_first", panel_first);
    // Its own memory and CPU, in a real run only: tooling runs are short
    // and their output is the point.
    if live {
        procwatch::watch(if cfg!(debug_assertions) {
            procwatch::Config::dev("deadbolt app")
        } else {
            procwatch::Config::release("deadbolt app")
        });
    }
    // A headless `--desktop` run drives every window, so they can reach each
    // other as in a live run (the menus' items act on the main window).
    let wired = live || argv.iter().any(|a| a == "--desktop");
    // Started for the panel, Deadbolt runs without a Dock icon so launching
    // doesn't activate it and the app you were in keeps focus; opening the
    // main window brings the icon back (`Windows::open_main`).
    let accessory = live && (panel_first || ask_host);
    let shortcut_file = live.then(|| Paths::get().config.with_file_name("app-shortcut"));
    let chosen = shortcut_file
        .as_deref()
        .map_or_else(|| Some(shortcut::default()), shortcut::load);
    rune::run_windows_with_args(rune::RunOptions { accessory }, argv, move |_| {
        // Process-wide, so it covers the panel too; `RUNE_GPU_BACKEND=wgpu` overrides it.
        // `.standard_menus()` ensures `--panel` and `--ask-host` accessory launches
        // still get macOS Edit/Window shortcuts (⌘V paste in passphrase, ⌘A, ⌘W).
        let mut main = rune::App::new(spec())
            .chrome(view::CHROME)
            .compositor(install::ashes::Ashes::default())
            .standard_menus()
            .gpu_backend(rune::GpuBackend::Metal);
        let mut quick = rune::App::new(panel::spec()).standard_menus().windowless();
        // Native menus are macOS's; headless scripts reach them everywhere.
        if cfg!(target_os = "macos") || headless {
            for item in panel::window::menu(chosen.as_ref()) {
                quick = quick.menu_item(item);
            }
        }
        // On Linux the panel is an overlay of the main window's App, and the
        // shortcut registers there (`panel::window::overlay_host`).
        let overlay = panel::window::overlay_host(live).then(|| {
            main.overlay(
                panel::window::overlay(),
                panel_app(live, true, reduced_motion),
            )
        });
        let windows = match &overlay {
            Some(panel) => panel::window::Windows::with_overlay(main.handle(), panel.clone()),
            None => panel::window::Windows::new(main.handle(), quick.handle()),
        };
        if let Some(panel) = &overlay {
            let windows = windows.clone();
            panel.update(move |s, _| s.windows = Some(windows));
        }
        let main_windows = windows.clone();
        let quick_handle = if overlay.is_some() {
            main.handle()
        } else {
            quick.handle()
        };
        main = main
            .init(move || {
                let mut app = if live {
                    let paths = Paths::get();
                    let launch = daemon::launch();
                    let mut app = App::new(Daemon::spawn(
                        paths.clone(),
                        launch.clone(),
                        daemon::Window::Main,
                    ));
                    app.onboarding.worker = Worker::new(paths.clone(), launch.clone());
                    app.devices.adder = devices::worker::Worker::new(paths.clone(), launch.clone());
                    app.devices.vaults = Worker::new(paths.clone(), launch);
                    app.installer = install::Installer::from_env(&paths);
                    app.switcher =
                        switcher::Switcher::load(paths.config.with_file_name("app-vault"));
                    app.daemon.set_vault(app.switcher.vault.clone());
                    if let Some(file) = shortcut_file {
                        app.hotkey = shortcut::Hotkey::live(quick_handle, file, chosen);
                    }
                    app
                } else {
                    App::new(Daemon::offline())
                };
                if wired {
                    app.windows = Some(main_windows);
                }
                app.reduced_motion = reduced_motion;
                app
            })
            .on_focus(|s, focused, tx| s.main_focus(focused, tx))
            .on_reopen(|s, has_visible, _| {
                if !has_visible && let Some(windows) = &s.windows {
                    windows.open_main();
                    return true;
                }
                false
            })
            // The close button and the Window menu's Close ask what ⌘W asks.
            .on_close_request(|s, _| {
                if s.may_close() {
                    rune::CloseResponse::Close
                } else {
                    rune::CloseResponse::Defer
                }
            })
            .on_close(|s, tx| s.quit(tx));
        // Registers on the panel's App and sets its menu: Rune attaches every
        // window before any queued update runs.
        if live {
            main.handle()
                .update(move |s, _| s.start_shortcut(panel_first));
        }
        let panel_windows = windows.clone();
        let mut quick = quick
            .init(move || {
                let mut app = panel_app(live, wired, reduced_motion);
                if wired {
                    app.windows = Some(panel_windows);
                }
                app
            })
            .on_focus(|s, focused, tx| s.panel_focus(focused, tx))
            .on_close(|s, tx| s.panel_closed(tx));
        if headless {
            quick = quick.global_shortcut(shortcut::DEFAULT, |s, tx| s.toggle_panel(tx));
        }
        // Headless too, so a `--script` with displays and a pointer shows where it's placed.
        if panel_first {
            main = windows.start_with_panel(main);
        } else if ask_host {
            main = main.windowless();
        }
        let mut specs = vec![rune::WindowSpec::from_app("main", main)];
        if overlay.is_none() {
            specs.push(panel::window::spec(quick));
        }
        launch.ok();
        launch.end();
        specs
    });
}

/// The panel's `App`, hidden until summoned when `wired` (its `windows` set
/// by the caller).
fn panel_app(live: bool, wired: bool, reduced_motion: bool) -> App {
    let mut app = if live {
        App::panel(Daemon::spawn(
            Paths::get(),
            daemon::launch(),
            daemon::Window::Panel,
        ))
    } else {
        App::panel(Daemon::offline())
    };
    if wired {
        app.window_focused = false;
        if let Some(panel) = &mut app.panel {
            panel.phase = panel::Phase::Hidden;
        }
    }
    app.reduced_motion = reduced_motion;
    app
}

/// True for a plain windowed run: no headless output, no scene, no script.
pub fn is_live(args: &rune::tooling::Args) -> bool {
    !args.headless() && args.scene.is_none() && args.script.is_none()
}

fn setup(s: &mut App, waker: Waker) {
    s.onboarding.worker.set_waker(waker.clone());
    s.devices.adder.set_waker(waker.clone());
    s.devices.vaults.set_waker(waker.clone());
    if let Some(installer) = &s.installer {
        installer.set_waker(waker.clone());
    }
    s.daemon.set_waker(waker);
    s.daemon.send(Job::Connect);
}

#[cfg(test)]
mod tests {
    use super::is_live;
    use rune::tooling::Args;

    fn live(argv: &[&str]) -> bool {
        is_live(&Args::parse_from(
            argv.iter().map(|a| a.to_string()).collect(),
        ))
    }

    #[test]
    fn tooling_runs_never_reach_the_daemon() {
        for argv in [
            &["--snap", "out.png"][..],
            &["--tree", "tree.json"],
            &["--trace", "run.jsonl"],
            &["--frames", "30", "--out", "frames"],
            &["--strip", "strip.png"],
            &["--script", "s.json"],
            &["--list-scenes"],
            &["--list-windows"],
            &["--first-pixels"],
            &["--scene", "vault"],
            &["--theme", "light", "--snap", "out.png"],
        ] {
            assert!(!live(argv), "{argv:?} would connect to the daemon");
        }
        assert!(live(&[]));
        assert!(live(&["--reduced-motion"]));
        assert!(live(&["--theme", "light"]));
    }
}
