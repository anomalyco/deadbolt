//! How the quick panel is reached (its global shortcut, the menus' "Open
//! Quick Panel", `--panel`, the main window's hint off macOS) and how its
//! window opens, closes and is placed.
//! The window is Rune's launcher panel: it takes keys without activating
//! Deadbolt and opens under the pointer. Clicking away dismisses the search
//! picker, while pending approval cards stay floating and shrink the window
//! tightly to the card. On Linux, where a launcher panel is an ordinary
//! window, the panel is a Rune overlay instead (`overlay`). The shortcut
//! itself is `crate::shortcut`.

use rune::{
    Align, AppHandle, ConfiguredOverlay, ConfiguredWindowOptions, Cx, DisplayTarget, El, Key,
    KeyEvent, KeyPolicy, MenuError, MenuItem, OverlayHandle, OverlayInput, OverlayOptions,
    OverlayPlacement, OverlaySpec, ScreenEdge, Shortcut, WindowOptions,
};

use deadbolt_proto::daemon::AskPrompt;

use crate::model::App;

/// Where the panel opens: centred near the top of the display under the
/// pointer, the window's top this many points down. Rune falls back to the
/// primary display if that one has gone.
pub const PLACE: (DisplayTarget, OverlayPlacement) = (
    DisplayTarget::UnderPointer,
    OverlayPlacement::Edge {
        edge: ScreenEdge::Top,
        margin: 160.0,
        align: Align::Center,
        inset: 0.0,
    },
);

/// `deadbolt-ui --panel` starts with the panel instead of the main window.
pub const FLAG: &str = "--panel";
/// `deadbolt-ui --ask-host` starts hidden as a macOS accessory waiting for
/// an incoming `Change::Ask` without flashing the main window or search bar.
pub const ASK_HOST_FLAG: &str = "--ask-host";

/// The default shortcut pressed inside Deadbolt: ⇧⌘Space (Ctrl+Shift+Space
/// off macOS). Only while it isn't registered globally (`App::shortcut_fallback`).
pub fn is_shortcut(ev: &KeyEvent) -> bool {
    is_default_shortcut(ev, cfg!(target_os = "macos"))
}

/// `crate::shortcut::DEFAULT`'s chord for a platform: its modifiers and no
/// others. The fallback used to ask for ⌘ everywhere, so off macOS the
/// shortcut the app names (Ctrl+Shift+Space) did nothing inside Deadbolt.
fn is_default_shortcut(ev: &KeyEvent, macos: bool) -> bool {
    let (primary, other) = if macos {
        (ev.mods.cmd, ev.mods.ctrl)
    } else {
        (ev.mods.ctrl, ev.mods.cmd)
    };
    ev.key == Key::Text(" ".into()) && primary && !other && ev.mods.shift && !ev.mods.alt
}

/// macOS `NSFloatingWindowLevel` (3): floats above normal app windows when
/// unfocused while staying below system Touch ID and menu-bar sheets.
pub const MACOS_FLOATING_LEVEL: isize = 3;

/// Tight window width around a floating `Ask` card (`ASK_W + 2 * MARGIN`), so
/// transparent side margins don't swallow clicks to windows beside the card.
pub const ASK_WINDOW_W: f32 = super::view::ASK_W + super::MARGIN * 2.0;

/// Borderless, transparent and non-activating: it takes keys while the app
/// you were in stays frontmost, and stays floating above normal windows when
/// an approval card waits on the person while they click elsewhere.
///
/// Without macOS's own window shadow: the window is a transparent margin
/// around the card, and macOS draws a window's shadow and rim around its
/// whole frame, a rectangle well outside the card. The card casts its own
/// (`view::elevate_card`).
pub fn options() -> ConfiguredWindowOptions {
    WindowOptions::launcher_panel().macos(|m| m.shadow(false).level(MACOS_FLOATING_LEVEL))
}

/// Builds the panel's `WindowSpec` with floating / always-on-top semantics
/// and content-fitted height (`ResizeAnchor::Top`) so floating approval cards
/// leave no transparent dead zone below or beside the card.
pub fn spec(app: rune::App<App>) -> rune::WindowSpec<App> {
    let mut spec = rune::WindowSpec::from_app("panel", app)
        .configured_options(options())
        .fit_content_height()
        .resize_anchor(rune::ResizeAnchor::Top)
        .float_on_open();
    spec.options.always_on_top = true;
    spec
}

/// Whether the panel is an overlay rather than a window: on Linux, in a
/// live run. There `launcher_panel` is an ordinary window, which the
/// compositor decorates, tiles or blurs like any other and which whatever
/// summoned it takes focus straight back from. An overlay is a layer-shell
/// surface on Wayland, override-redirect on X11, and falls back to a bare
/// toplevel on a compositor with neither (GNOME).
pub fn overlay_host(live: bool) -> bool {
    live && cfg!(target_os = "linux")
}

/// The panel as an overlay (`overlay_host`): the whole display under the
/// pointer, taking keys when shown, with the card where `PLACE` puts the
/// window (`overlay_view`). Covering the display keeps the pointer over it,
/// so a desktop whose focus follows the mouse (Hyprland) can't take the keys
/// back as soon as the pointer moves.
pub fn overlay() -> ConfiguredOverlay<App> {
    OverlaySpec::new("Deadbolt", super::SIZE, overlay_view)
        .options(OverlayOptions {
            placement: Some(OverlayPlacement::FullScreen),
            display: PLACE.0,
            keys: KeyPolicy::OnDemand,
            input: OverlayInput::Regions,
            ..OverlayOptions::default()
        })
        .setup(super::setup)
        .poll(|s, now, tx| s.poll(now, tx))
        .on_key(|s, ev, tx| s.panel_key(ev, tx))
        .on_focus(|s, focused, tx| s.panel_focus(focused, tx))
}

/// The overlay's view: the panel as its window would show it, over a clear
/// backdrop that closes the search panel when clicked, as clicking away from
/// the window does on macOS. With an approval card up the backdrop takes no
/// clicks, so they reach the windows behind it while the card waits.
pub fn overlay_view(s: &App, cx: &mut Cx<App>) -> El {
    let ask = s.shown_ask().is_some();
    let w = if ask { ASK_WINDOW_W } else { super::SIZE.0 };
    let (display_w, _) = cx.window_size();
    let OverlayPlacement::Edge { margin: top, .. } = PLACE.1 else {
        unreachable!("the panel opens at an edge")
    };
    let mut backdrop = rune_kit::scrim_tx("panel-backdrop", |s: &mut App, tx| {
        if s.shown_ask().is_none() {
            s.dismiss(tx);
        }
    });
    if !ask {
        backdrop = backdrop.hit();
    }
    let panel = super::view::panel(s, cx);
    rune::el().w_full().h_full().child(backdrop).child(
        rune::el()
            .absolute(((display_w - w) / 2.0).max(0.0), top)
            .w(w)
            .child(panel)
            .hit(),
    )
}

/// What shows the panel: its own `App`'s window, or an overlay (`overlay_host`).
#[derive(Clone)]
enum Host {
    Window(AppHandle<App>),
    Overlay(OverlayHandle<App>),
}

impl Host {
    fn update(&self, f: impl FnOnce(&mut App, &mut rune::Tx) + Send + 'static) {
        match self {
            Host::Window(panel) => panel.update(f),
            Host::Overlay(panel) => panel.update(f),
        }
    }

    /// Shown and given the keys, placed as `PLACE` first when `place`.
    fn show(&self, place: bool) {
        let (display, placement) = PLACE;
        match self {
            Host::Window(panel) => {
                if place {
                    panel.place(display, placement);
                }
                panel.open();
            }
            Host::Overlay(panel) => {
                // It covers the display; `overlay_view` places the card.
                if place {
                    panel.set_display(display);
                }
                panel.show();
                panel.request_keys();
            }
        }
    }

    fn hide(&self) {
        match self {
            Host::Window(panel) => panel.hide(),
            Host::Overlay(panel) => panel.hide(),
        }
    }
}

/// Both windows, so each can reach the other (`App::windows`; in the main
/// window None headless and in tests): the main window summons the panel and
/// changes its shortcut, the panel places and hides itself and opens the main
/// window for onboarding, and closing the main window quits through the panel
/// so its copy is cleared too.
#[derive(Clone)]
pub struct Windows {
    main: AppHandle<App>,
    panel: Host,
}

impl Windows {
    pub fn new(main: AppHandle<App>, panel: AppHandle<App>) -> Windows {
        Windows {
            main,
            panel: Host::Window(panel),
        }
    }

    /// The panel as an overlay (`overlay_host`).
    pub fn with_overlay(main: AppHandle<App>, panel: OverlayHandle<App>) -> Windows {
        Windows {
            main,
            panel: Host::Overlay(panel),
        }
    }

    /// The global shortcut, from the main window when the panel is an
    /// overlay: as `App::toggle_panel` in the panel.
    pub fn toggle_panel(&self) {
        self.panel.update(|s, tx| s.toggle_panel(tx));
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn quit_main(&self) {
        self.main.update(|main, tx| main.quit(tx));
    }

    /// Brings the panel up fresh (see `App::summon`), placed under the pointer and in front.
    pub fn summon_panel(&self) {
        self.panel.update(|s, tx| {
            if !s.ask_verifying() {
                s.cancel_pending_ask();
                s.summon(tx);
            }
        });
        self.present_panel();
    }

    /// Opens (or updates) the Quick Panel for an incoming `deadbolt ask` prompt.
    pub fn summon_ask(&self, prompt: AskPrompt) {
        self.panel.update(move |s, tx| s.summon_ask(prompt, tx));
    }

    /// Closes the Quick Panel if it is showing the pending `ask` with `id`.
    pub fn dismiss_ask(&self, id: String) {
        self.panel.update(move |s, tx| s.dismiss_ask(&id, tx));
    }

    /// Places the panel under the pointer and puts it in front.
    pub fn present_panel(&self) {
        self.panel.show(true);
    }

    /// Gives key focus back to the open panel after the system Touch ID sheet closes.
    pub fn focus_panel(&self) {
        self.panel.show(false);
    }

    /// For `--panel`: the main window waits to be opened, and the panel comes up.
    pub fn start_with_panel(&self, main: rune::App<App>) -> rune::App<App> {
        self.summon_panel();
        main.windowless()
    }

    /// The close fade has finished.
    pub fn hide_panel(&self) {
        self.panel.hide();
    }

    /// Opens the main window, with the Dock icon a `--panel` start went without.
    pub fn open_main(&self) {
        self.main.set_dock_icon(true);
        self.main.open();
    }

    /// Brings the main window forward for another launch: shown, restored
    /// and focused, with the launcher's activation token so a Wayland
    /// compositor lets it take focus. The Dock icon comes back as in `open_main`.
    pub fn activate_main(&self, token: Option<String>) {
        self.main.set_dock_icon(true);
        match token {
            Some(token) => self.main.activate(token),
            None => self.main.open(),
        }
    }

    /// Tells the panel whether ⇧⌘Space inside it still closes it.
    pub fn shortcut_fallback(&self, on: bool) {
        self.panel.update(move |s, _| s.shortcut_fallback = on);
    }

    /// Shows `shortcut` beside the menus' "Open Quick Panel".
    pub fn set_menu(&self, shortcut: Option<&Shortcut>) {
        // An overlay has no menus; native menus are macOS's anyway.
        let Host::Window(panel) = &self.panel else {
            return;
        };
        match panel.set_menu(menu(shortcut)) {
            Ok(()) | Err(MenuError::Unsupported | MenuError::NotRunning) => {}
            Err(e) => eprintln!("Couldn't update the menu: {e}"),
        }
    }

    /// "Import Passwords…": the main window, in front, with its import view
    /// (⌘K's card, open under the menu's key equivalent, closed first).
    pub fn show_import(&self) {
        self.main.update(|s, tx| {
            s.yield_palette(tx);
            s.show_import();
        });
        self.open_main();
    }

    /// "Settings…": the main window, in front, on Settings (⌘K's card closed
    /// first, as for Import).
    pub fn show_settings(&self) {
        self.main.update(|s, tx| {
            s.yield_palette(tx);
            s.open_settings();
        });
        self.open_main();
    }

    /// "New Item": the main window, in front, with a form for a new login.
    pub fn new_item(&self) {
        self.main.update(|s, tx| s.from_menu(App::new_item, tx));
    }

    /// "Edit Item": the main window, in front, editing the selected item.
    pub fn edit_item(&self) {
        self.main
            .update(|s, tx| s.from_menu(App::edit_selected, tx));
    }

    /// "Delete Item…": the main window, in front, asking to delete the selected item.
    pub fn delete_item(&self) {
        self.main.update(|s, tx| s.from_menu(App::ask_delete, tx));
    }

    /// Quits from the main window through the panel, so the panel clears its copy first.
    pub fn quit(&self) {
        self.panel.update(|panel, tx| {
            panel.close(tx);
            tx.quit();
        });
    }
}

/// The menus' item, in the app menu and the Dock menu.
pub const OPEN: &str = "Open Quick Panel";

/// The panel's `App` owns the menus, so headless `--window panel` scripts
/// reach them (`{"menu": "Open Quick Panel"}`). Native menus are macOS's;
/// elsewhere the hint bar's `entry` is the way in, and the main window takes
/// ⇧⌘I itself (`App::import_key`).
pub fn menu(shortcut: Option<&Shortcut>) -> Vec<MenuItem<App>> {
    let mut item = MenuItem::new(OPEN, |s: &mut App, tx| s.show_panel(tx));
    if let Some(shortcut) = shortcut {
        item = item.key_equivalent(shortcut.clone());
    }
    let dock = MenuItem::new(OPEN, |s: &mut App, tx| s.show_panel(tx))
        .id("dock-quick")
        .dock();
    let import = MenuItem::new(crate::import::MENU, |s: &mut App, _| {
        windows(s, Windows::show_import)
    })
    .menu("File")
    .key_equivalent(import_shortcut());
    let new = MenuItem::new(crate::edit::NEW, |s: &mut App, _| {
        windows(s, Windows::new_item)
    })
    .menu("File")
    .key_equivalent(edit_shortcut('n'));
    let edit = MenuItem::new(crate::edit::EDIT, |s: &mut App, _| {
        windows(s, Windows::edit_item)
    })
    .menu("File")
    .key_equivalent(edit_shortcut('e'));
    // No ⌘⌫ here: a menu's key equivalent comes before the window, and ⌘⌫ in a
    // text field deletes to the line's start. The window takes it (`App::edit_key`).
    let delete = MenuItem::new(crate::edit::DELETE, |s: &mut App, _| {
        windows(s, Windows::delete_item)
    })
    .menu("File");
    // No .menu(): the app menu, after About, where a Mac puts Settings.
    let settings = MenuItem::new(crate::settings::SETTINGS, |s: &mut App, _| {
        windows(s, Windows::show_settings)
    })
    .key_equivalent(settings_shortcut());
    vec![item, dock, settings, new, edit, delete, import]
}

/// ⌘,, "Settings…": the same chord the window takes (App::nav_key).
#[expect(clippy::expect_used, reason = "a constant")]
fn settings_shortcut() -> Shortcut {
    "super+comma".parse().expect("parses")
}

/// An item menu's action, on the windows. Nothing while the quick panel is
/// up: its keys are its own.
fn windows(s: &App, f: fn(&Windows)) {
    if s.panel_phase()
        .is_some_and(|p| p != crate::panel::Phase::Hidden)
    {
        return;
    }
    if let Some(windows) = &s.windows {
        f(windows);
    }
}

/// ⌘N and ⌘E, "New Item" and "Edit Item".
#[expect(clippy::expect_used, reason = "constants")]
fn edit_shortcut(key: char) -> Shortcut {
    format!("super+{key}").parse().expect("parses")
}

/// ⇧⌘I, "Import Passwords…".
#[expect(clippy::expect_used, reason = "a constant")]
pub fn import_shortcut() -> Shortcut {
    "shift+super+i".parse().expect("parses")
}

#[cfg(test)]
mod tests {
    use rune::{Key, KeyEvent, Mods, Shortcut};

    use super::{is_default_shortcut, is_shortcut};

    fn space(mods: Mods) -> KeyEvent {
        KeyEvent {
            key: Key::Text(" ".into()),
            mods,
        }
    }

    /// The fallback inside Deadbolt is the default shortcut's own chord on
    /// each platform: ⇧⌘Space on macOS, Ctrl+Shift+Space elsewhere.
    #[test]
    fn the_fallback_is_the_default_shortcut_on_each_platform() {
        let cmd = Mods {
            cmd: true,
            shift: true,
            ..Mods::default()
        };
        let ctrl = Mods {
            ctrl: true,
            shift: true,
            ..Mods::default()
        };
        assert!(is_default_shortcut(&space(cmd), true));
        assert!(!is_default_shortcut(&space(ctrl), true));
        assert!(is_default_shortcut(&space(ctrl), false));
        assert!(!is_default_shortcut(&space(cmd), false));

        // Its modifiers and no others, and Space only.
        for macos in [true, false] {
            let own = if macos { cmd } else { ctrl };
            for extra in [
                Mods { alt: true, ..own },
                Mods {
                    cmd: true,
                    ctrl: true,
                    ..own
                },
                Mods {
                    shift: false,
                    ..own
                },
            ] {
                assert!(!is_default_shortcut(&space(extra), macos), "{extra:?}");
            }
            let other = KeyEvent {
                key: Key::Text("a".into()),
                mods: own,
            };
            assert!(!is_default_shortcut(&other, macos));
        }

        // And on this platform it is the chord `shortcut::DEFAULT` names.
        let default: Shortcut = crate::shortcut::default();
        let here = if cfg!(target_os = "macos") { cmd } else { ctrl };
        assert!(is_shortcut(&space(here)), "{default:?}");
        assert_eq!(
            crate::shortcut::DEFAULT.contains("ctrl"),
            !cfg!(target_os = "macos")
        );
    }
}
