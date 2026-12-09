//! How the quick panel is reached (its global shortcut, the menus' "Open
//! Quick Panel", `--panel`, the main window's hint off macOS) and how its
//! window opens, closes and is placed.
//! The window is Rune's launcher panel: it takes keys without activating
//! Deadbolt and opens under the pointer. Clicking away dismisses the search
//! picker, while pending approval cards stay floating and shrink the window
//! tightly to the card. The shortcut itself is `crate::shortcut`.

use rune::{
    Align, AppHandle, ConfiguredWindowOptions, DisplayTarget, El, Key, KeyEvent, MenuError,
    MenuItem, OverlayPlacement, ScreenEdge, Shortcut, WindowOptions,
};
use rune_kit::Kit;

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

/// Both windows, so each can reach the other (`App::windows`; in the main
/// window None headless and in tests): the main window summons the panel and
/// changes its shortcut, the panel places and hides itself and opens the main
/// window for onboarding, and closing the main window quits through the panel
/// so its copy is cleared too.
#[derive(Clone)]
pub struct Windows {
    main: AppHandle<App>,
    panel: AppHandle<App>,
}

impl Windows {
    pub fn new(main: AppHandle<App>, panel: AppHandle<App>) -> Windows {
        Windows { main, panel }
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
        let (display, placement) = PLACE;
        self.panel.place(display, placement);
        self.panel.open();
    }

    /// Gives key focus back to the open panel after the system Touch ID sheet closes.
    pub fn focus_panel(&self) {
        self.panel.open();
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
        match self.panel.set_menu(menu(shortcut)) {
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

/// The main window's way in off macOS, where there are no native menus: the
/// hint bar shows the shortcut, and a click opens the panel.
pub fn entry(s: &App, k: &Kit) -> Option<El> {
    if cfg!(target_os = "macos") {
        return None;
    }
    let keys = s
        .hotkey
        .shortcut
        .as_ref()
        .map(rune::Shortcut::keycaps)
        .unwrap_or_default();
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    Some(
        crate::view::hint(k, "h-panel", &keys, "Quick panel")
            .label("Open quick panel")
            .on_press(|s: &mut App| s.open_panel()),
    )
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
