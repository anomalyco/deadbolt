//! The vault's keyboard: everything without a mouse. The search has the keys
//! first; ⇥ moves into the item's fields and back out, ⌘K opens the actions
//! for the item, ? lists every shortcut, ⌘, has Settings, ⇧⌘⌫ Recently
//! Deleted, ⌃1–⌃4 the rail's sections, and Esc backs out of each. `SHORTCUTS` is the map the ? sheet and Settings show.

use deadbolt_proto::daemon::FieldInfo;
use rune::{Chord, ChordKey, ChordMod, Key, KeyEvent, Mods, Tx};

use crate::daemon::Job;
use crate::model::{App, Screen, Section, VaultPane, is_secret};

/// Every shortcut, as the ? sheet and Settings list them.
pub const SHORTCUTS: &[(&[&str], &str)] = &[
    (&["⌘", "F"], "Search"),
    (&["↑", "↓"], "Move (or J K)"),
    (&["⌘", "1–9"], "Jump to an item"),
    (&["↵"], "Copy password"),
    (&["⇧", "↵"], "Copy username"),
    (&["⌥", "↵"], "Copy code"),
    (&["O"], "Open the website"),
    (&["⇥"], "Move into the fields"),
    (&["Space"], "Show a secret"),
    (&["⌘", "K"], "Actions"),
    (&["⌘", "N"], "New item"),
    (&["⌃", "⇥"], "Change a new item's type"),
    (&["⌘", "E"], "Edit"),
    (&["⌘", "D"], "Favorite"),
    (&["⌘", "⌫"], "Delete"),
    (&["⇧", "⌘", "⌫"], "Recently deleted"),
    (&["⌘", ","], "Settings"),
    (&["⌃", "1–4"], "Sections"),
    (&["⌃", "0"], "Vaults"),
    (&["⌘", "L"], "Lock"),
    (&["⇧", "⌘", "Space"], "Quick panel"),
    (&["⇧", "⌘", "I"], "Import"),
    (&["⌘", "W"], "Close the window"),
    (&["?"], "Shortcuts"),
];

/// Where the keys are, past the search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nav {
    /// ⇥ moved into the item: the name of the shown field the keys act on.
    /// A name, not an index: a sync or an edit that adds or removes a field
    /// can't make ⏎ copy whatever field took its place.
    pub field: Option<String>,
    /// ⌘K's actions are open, on this row.
    pub palette: Option<usize>,
    /// ⌘K's `Filter by tag…` sub-view is open, on `tag_row`.
    pub palette_tags: bool,
    pub tag_row: usize,
    /// The ? sheet shows.
    pub sheet: bool,
    /// The Settings row the keys are on.
    pub row: usize,
    /// Settings draws that row: the keys opened the page or moved since the
    /// last press. A press hides it again, so a pointer never leaves a row
    /// lit behind it.
    pub keyed: bool,
    /// The Settings choice whose menu is open.
    pub menu: Option<crate::settings::Row>,
}

/// Whether the item page shows this field. A passkey shows its site,
/// username, date and notes; its credential id and user handle are the
/// site's bookkeeping, and the daemon never sends its private key. A
/// login's taught form is the browser's bookkeeping too.
pub fn shown(kind: &str, field: &str) -> bool {
    match kind {
        "passkey" => matches!(field, "rp-id" | "username" | "created" | "notes"),
        "login" => field != deadbolt_core::site::recipe::RECIPE_FIELD,
        _ => true,
    }
}

/// Control held as a key of its own, beside ⌘. Only macOS has one: off it
/// Ctrl is the command key, and Rune sets `cmd` with it (Ctrl+K arrives as
/// `{ cmd, ctrl }`), so a ⌘ chord that turned Control away would turn away
/// every Ctrl chord there.
pub(crate) fn ctrl(mods: Mods) -> bool {
    mods.ctrl && cfg!(target_os = "macos")
}

/// ⌃⇥, or ⌃⇧⇥ back: Control and Tab, without ⌘ on macOS, so Ctrl+Tab
/// elsewhere.
pub(crate) fn ctrl_tab(ev: &KeyEvent) -> bool {
    let tab = Chord::new(ChordKey::Tab).with(ChordMod::Ctrl);
    tab.matches(ev) || tab.with(ChordMod::Shift).matches(ev)
}

pub(crate) fn plain(ev: &KeyEvent) -> bool {
    !ev.mods.cmd && !ev.mods.shift && !ev.mods.alt && !ctrl(ev.mods)
}

pub(crate) fn chord(ev: &KeyEvent, c: char) -> bool {
    ev.is_command(c) && !ev.mods.shift && !ev.mods.alt && !ctrl(ev.mods)
}

/// J and K, ↑ and ↓: -1, 1 or none.
pub(crate) fn step(ev: &KeyEvent, letters: bool) -> Option<isize> {
    if !plain(ev) {
        return None;
    }
    match &ev.key {
        Key::Up => Some(-1),
        Key::Down => Some(1),
        Key::Text(t) if letters && t == "k" => Some(-1),
        Key::Text(t) if letters && t == "j" => Some(1),
        _ => None,
    }
}

impl App {
    /// The selected item's fields as its page shows them, in order.
    pub fn shown_fields(&self) -> Vec<&FieldInfo> {
        let Some(item) = self.selected_item() else {
            return Vec::new();
        };
        let Some(full) = self.page().filter(|d| d.id == item.id) else {
            return Vec::new();
        };
        full.fields
            .iter()
            .filter(|f| shown(&full.kind, &f.name))
            .collect()
    }

    /// The field ⇥ moved into, if it's still there by name.
    pub fn focused_field(&self) -> Option<&FieldInfo> {
        let name = self.nav.field.as_deref()?;
        self.shown_fields().into_iter().find(|f| f.name == name)
    }

    /// Whether letters type into the search rather than acting.
    fn typing(&self) -> bool {
        self.search.focused
    }

    /// The main window's vault keys, before the overlays and the list
    /// (`search_key`, `on_key`): ⌘K's actions and the ? sheet take every key
    /// while open, then ⌘, and ⇥, then the keys of the field ⇥ moved into.
    /// `None` for keys they leave alone.
    pub(crate) fn nav_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        if self.screen != Screen::Vault || self.installing() {
            return None;
        }
        if self.nav.palette.is_some() {
            return Some(self.palette_window_key(ev, tx));
        }
        if self.panel.is_some() {
            return chord(ev, 'k').then(|| {
                self.open_palette();
                true
            });
        }
        if crate::switcher::is_shortcut(ev) && !self.hotkey.recorder.is_recording() {
            tx.instant();
            self.toggle_vault_menu();
            return Some(true);
        }
        // The open menu takes ↑↓, ↵ and Esc.
        if self.switcher.open {
            return Some(false);
        }
        if self.nav.sheet {
            if matches!(ev.key, Key::Escape | Key::Enter) || is_question(ev) {
                self.nav.sheet = false;
            }
            // Locking still locks.
            return (!chord(ev, 'l')).then_some(true);
        }
        if chord(ev, ',') {
            if self.settings_open() {
                self.close_settings();
                self.search.focused = true;
            } else {
                tx.blur();
                self.open_settings();
            }
            return Some(true);
        }
        if is_trash_shortcut(ev) {
            self.toggle_trash();
            return Some(true);
        }
        if let Some(section) = section_shortcut(ev)
            && !self.hotkey.recorder.is_recording()
        {
            tx.instant();
            if section == Section::Settings {
                tx.blur();
            }
            self.open_section(section);
            return Some(true);
        }
        if self.pane.replaces_item() {
            // ⌘F leaves for Items' search.
            if chord(ev, 'f') && !self.hotkey.recorder.is_recording() {
                tx.instant();
                self.open_section(Section::Items);
                self.focus_search();
                return Some(true);
            }
            return None;
        }
        // The form and the import view have keys of their own.
        let free = !self.editing() && !self.import_showing() && !self.drop_hovering();
        if !free || self.edit.delete.is_some() {
            return None;
        }
        if chord(ev, 'k') {
            self.open_palette();
            return Some(true);
        }
        if chord(ev, 'd') {
            self.toggle_favorite(tx);
            return Some(true);
        }
        if is_question(ev) && (!self.typing() || self.search.text.is_empty()) {
            self.nav.sheet = true;
            return Some(true);
        }
        // ⌘1–9, macOS only: elsewhere Ctrl is ⌘ too, and Ctrl+1–4 are the
        // sections (`section_shortcut`, ⌃1–4 on macOS).
        if let Key::Command(c @ '1'..='9') = ev.key
            && ev.mods.cmd
            && !ev.mods.shift
            && !ev.mods.alt
            && !ev.mods.ctrl
        {
            let at = c as usize - '1' as usize;
            if let Some(id) = self.visible().get(at).map(|i| i.id.clone()) {
                tx.instant();
                self.select_by_hand(id.clone(), 0);
                tx.scroll_into_view(format!("item-{id}"));
            }
            return Some(true);
        }
        if chord(ev, 'o') || (!self.typing() && is_letter(ev, "o")) {
            self.open_site(tx);
            return Some(true);
        }
        if self.nav.field.is_some() {
            return self.field_key(ev, tx);
        }
        if ev.key == Key::Tab && !ev.mods.cmd && !ev.mods.alt && !ctrl(ev.mods) {
            if !ev.mods.shift
                && let Some(first) = self.shown_fields().first()
            {
                tx.instant();
                self.nav.field = Some(first.name.clone());
                self.search.focused = false;
            }
            return Some(true);
        }
        if !self.typing()
            && let Some(by) = step(ev, true).filter(|_| matches!(ev.key, Key::Text(_)))
        {
            self.move_selection(by, tx);
            return Some(true);
        }
        None
    }

    /// Keys on the field ⇥ moved into: ↑↓ (or J K) move between fields, Space
    /// shows or hides a secret, ↵ copies it, and ⇥ or Esc go back to the search.
    /// `None` for keys it leaves to the vault (⌘L, ⌘F, ⌘N, ⌘E, ⌘⌫, ⇧⌘I, ⇧⌘B, typing).
    fn field_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        let names: Vec<String> = self
            .shown_fields()
            .into_iter()
            .map(|f| f.name.clone())
            .collect();
        let Some(at) = self
            .nav
            .field
            .as_deref()
            .and_then(|name| names.iter().position(|n| n == name))
        else {
            // The field the keys were on is gone: a sync or an edit changed
            // the page. Forget it, and swallow only the keys that field
            // would have taken (⇥, Esc, ⏎, Space, ↑↓), so ⏎ can't fall
            // through to the list and copy some other secret. Everything
            // else (⌘L, ⌘F, ⌘N, ⌘E, typing) reaches the vault.
            self.nav.field = None;
            if matches!(ev.key, Key::Tab | Key::Escape)
                && !ev.mods.cmd
                && !ev.mods.alt
                && !ctrl(ev.mods)
            {
                self.leave_fields();
                return Some(true);
            }
            let acts = step(ev, true).is_some()
                || (plain(ev) && matches!(ev.key, Key::Enter))
                || (plain(ev) && matches!(&ev.key, Key::Text(t) if t == " "));
            return acts.then_some(true);
        };
        if let Some(by) = step(ev, true) {
            let next = (at as isize + by).clamp(0, names.len() as isize - 1) as usize;
            tx.instant();
            self.nav.field = Some(names[next].clone());
            tx.scroll_into_view(format!("field-{}", names[next]));
            return Some(true);
        }
        let field = self.shown_fields()[at].clone();
        match &ev.key {
            Key::Tab | Key::Escape if !ev.mods.cmd && !ev.mods.alt && !ctrl(ev.mods) => {
                tx.instant();
                self.leave_fields();
            }
            Key::Text(t) if t == " " && plain(ev) => {
                if is_secret(&field.kind) && field.kind != "otp" {
                    self.toggle_reveal(&field.name);
                }
            }
            Key::Enter if !ev.mods.cmd && !ctrl(ev.mods) && (ev.mods.shift || ev.mods.alt) => {
                return Some(self.list_key(ev, tx));
            }
            Key::Enter if plain(ev) => self.copy_field(&field.name, tx),
            // Typing goes back to the search with what was typed (`vault_key` / `search`).
            Key::Text(t)
                if !ev.mods.cmd && !ev.mods.alt && !ctrl(ev.mods) && !t.trim().is_empty() =>
            {
                self.nav.field = None;
                return None;
            }
            _ => {
                if chord(ev, 'd') {
                    self.toggle_favorite(tx);
                    return Some(true);
                }
                if chord(ev, 'n')
                    || chord(ev, 'e')
                    || crate::import::is_shortcut(ev)
                    || (ev.key == Key::Backspace
                        && ev.mods.cmd
                        && !ev.mods.shift
                        && !ev.mods.alt
                        && !ctrl(ev.mods))
                {
                    self.nav.field = None;
                }
                return None;
            }
        }
        Some(true)
    }

    /// Back from the fields to the search.
    pub fn leave_fields(&mut self) {
        self.nav.field = None;
        self.search.focused = true;
    }

    /// ↑↓, J and K on the list: the item replaces at once.
    pub(crate) fn move_selection(&mut self, by: isize, tx: &mut Tx) {
        tx.instant();
        self.step(by);
        if let Some(id) = &self.selected {
            tx.scroll_into_view(format!("item-{id}"));
        }
    }

    /// O and ⌘O: the item's website in the browser.
    pub fn open_site(&mut self, tx: &mut Tx) {
        let Some(url) = self.site() else { return };
        if let Err(e) = tx.open_url(&url) {
            self.notice = Some(format!("Couldn't open {url}: {e}"));
        }
    }

    /// The selected item's website, with a scheme if it had none: a login's
    /// URL field, or a passkey's relying party (a domain, so always https).
    /// Only an http or https address with a host is one.
    pub fn site(&self) -> Option<String> {
        let full = self.page()?;
        let (name, kind) = if full.kind == "passkey" {
            ("rp-id", "text")
        } else {
            ("url", "url")
        };
        let field = full.fields.iter().find(|f| f.name == name)?;
        if field.kind != kind {
            return None;
        }
        web_address(field.value.trim(), kind == "url")
    }

    /// The vault's keys wherever focus is, after overlays and the import view
    /// (`on_key`): the list's, ⌘F to the search, and typing into it from
    /// anywhere.
    pub(crate) fn vault_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if chord(ev, 'f') {
            self.nav.field = None;
            self.focus_search();
            return true;
        }
        if let Key::Text(t) = &ev.key
            && !ev.mods.cmd
            && !ev.mods.alt
            && !ctrl(ev.mods)
            && !t.trim().is_empty()
            && !self.search.focused
            && !self.editing()
        {
            tx.instant();
            self.nav.field = None;
            self.search.focused = true;
            self.search.set_caret(self.search.text.len());
            self.search.insert(t);
            self.search_changed();
            return true;
        }
        self.list_key(ev, tx)
    }

    /// ↑↓ select, ⏎, ⇧⏎ and ⌥⏎ copy, esc clears the search.
    pub(crate) fn list_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if let Some(by) = step(ev, false) {
            self.move_selection(by, tx);
            return true;
        }
        match ev.key {
            Key::Enter if !ev.mods.cmd && !ctrl(ev.mods) => {
                let field = match (ev.mods.shift, ev.mods.alt) {
                    (false, true) => "otp",
                    (true, false) => "username",
                    (false, false) => self.primary_field(),
                    (true, true) => return false,
                };
                self.copy_selected(field, tx);
            }
            Key::Escape if !self.search.text.is_empty() => {
                // As typing does, clearing the search replaces the list at once.
                tx.instant();
                self.search.clear();
                self.search_changed();
            }
            Key::Escape => {}
            _ => return false,
        }
        true
    }

    /// ⌘,: Settings in the item's place, on its first row. Only the vault
    /// has it: not the quick panel, onboarding, a form, the delete confirm,
    /// or the install page.
    pub fn open_settings(&mut self) {
        if self.screen != Screen::Vault
            || self.panel.is_some()
            || self.installing()
            || self.editing()
            || self.deleting()
        {
            return;
        }
        if self.settings_open() {
            // Already showing: a second ⌘, refreshes what the daemon says
            // rather than putting the keys back on the first row.
            self.daemon.send(Job::Status);
            return;
        }
        self.cancel_delete();
        self.import.hover = false;
        self.set_pane(VaultPane::Settings);
        self.nav = Nav {
            keyed: true,
            ..Nav::default()
        };
        self.search.focused = false;
        // The page draws the daemon's settings, and another window or the
        // CLI may have changed them since this one last heard.
        self.daemon.send(Job::Status);
    }

    /// Keys that act before the search editor and before the vault's list:
    /// the quick-panel fallback, ⌘K / ? / ⌘, / ⇥ fields, Settings or the
    /// install page, the import view, and the form or delete confirm.
    fn intercept_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        if !self.hotkey.recorder.is_recording() && self.panel_shortcut(ev, tx) {
            return Some(true);
        }
        if let Some(handled) = self.close_key(ev, tx) {
            return Some(handled);
        }
        if let Some(handled) = self.leave_key(ev, tx) {
            return Some(handled);
        }
        if let Some(handled) = self.devices_sheet_key(ev, tx) {
            return Some(handled);
        }
        if let Some(handled) = self.nav_key(ev, tx) {
            return Some(handled);
        }
        if let Some(handled) = self.overlay_key(ev, tx) {
            return Some(handled);
        }
        if let Some(handled) = self.import_key(ev) {
            return Some(handled);
        }
        self.edit_key(ev, tx)
    }

    /// ⌘W, before any page, sheet or list can swallow it. The main window's
    /// is the Window menu's Close, which Rune runs once no key handler takes
    /// the key: so none here does, whatever is showing, unless the window
    /// may not close yet (`may_close`). The quick panel has no title bar to
    /// close; `⌘W` explicitly dismisses it, cancelling any pending `Ask`
    /// rather than denying it. `None` for any other key, and while
    /// Settings records a shortcut, which may be ⌘W.
    pub(crate) fn close_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        if !chord(ev, 'w') || self.hotkey.recorder.is_recording() {
            return None;
        }
        if self.panel.is_some() {
            if !self.ask_verifying() {
                self.dismiss(tx);
            }
            return Some(true);
        }
        Some(!self.may_close())
    }

    /// Whether the main window may close now, by ⌘W, its close button or the
    /// Window menu alike. Closing quits, and a quit throws away what only
    /// this window holds: a new vault's recovery words, shown once, and a
    /// changed form. Either keeps the window and says why.
    pub(crate) fn may_close(&mut self) -> bool {
        use crate::onboarding::Step;
        use crate::view::{Notice, Severity};

        if self.screen == Screen::Onboarding
            && matches!(
                self.onboarding.step,
                Step::Recovery(_) | Step::Done { kit: Some(_), .. }
            )
        {
            // The moment still showing: go to the words it was holding.
            if matches!(self.onboarding.step, Step::Done { .. }) {
                self.begin_recovery();
            }
            self.onboarding.notice = Some(Notice::new(
                Severity::Caution,
                "Save your recovery kit first. It won’t show again once this window closes.",
                "",
            ));
            return false;
        }
        !(self.editing() && !self.leave_edit())
    }

    /// Keys in the search field (the vault's and the panel's), before its
    /// editor. True when handled.
    pub fn search_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        self.intercept_key(ev, tx)
            .unwrap_or_else(|| self.list_key(ev, tx))
    }

    /// Keys for Settings or the install page, which sit in the vault's place:
    /// Escape closes them, Settings' rows take the arrows, ↵ and Space, and
    /// nothing else reaches the vault behind. `None` when neither is open.
    fn overlay_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        // The quick panel has no Settings or install offer; its keys are its own.
        if self.screen != Screen::Vault || self.panel.is_some() {
            return None;
        }
        let pane = self.pane;
        if matches!(pane, VaultPane::Item | VaultPane::Import) {
            return None;
        }
        // Import Passwords… leaves either for the import view, as the menu
        // item does; without native menus the key is the only way.
        if crate::import::is_shortcut(ev) && !self.hotkey.recorder.is_recording() {
            return None;
        }
        // Locking still locks.
        if chord(ev, 'l') && !self.hotkey.recorder.is_recording() {
            return None;
        }
        match pane {
            VaultPane::Settings => return Some(self.settings_key(ev, tx)),
            VaultPane::Trash => return Some(self.trash_key(ev, tx)),
            VaultPane::Activity => return Some(self.page_key(ev, tx)),
            VaultPane::Devices => return Some(self.devices_key(ev, tx)),
            VaultPane::Install | VaultPane::Item | VaultPane::Import => {}
        }
        match ev.key {
            Key::Escape => self.close_installer(),
            // An installed command is the page's end: ↵ leads back, as the button says.
            Key::Enter
                if pane == VaultPane::Install
                    && self.installer.as_ref().is_some_and(|i| i.installed()) =>
            {
                self.close_installer()
            }
            Key::Tab => return Some(false),
            _ => {}
        }
        Some(true)
    }

    /// The keys on a section's page that has none of its own: Esc goes back
    /// to Items, and typing goes there to search. Nothing else reaches the
    /// items behind it.
    pub(crate) fn page_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        match &ev.key {
            Key::Escape if plain(ev) => {
                tx.instant();
                self.open_section(Section::Items);
            }
            Key::Text(t)
                if !ev.mods.cmd && !ev.mods.alt && !ev.mods.ctrl && !t.trim().is_empty() =>
            {
                tx.instant();
                self.open_section(Section::Items);
                self.search.set_caret(self.search.text.len());
                self.search.insert(t);
                self.search_changed();
            }
            _ => {}
        }
        true
    }

    /// App-level keys: before the focused field when there is none, after it
    /// otherwise. In the vault that includes the list's keys, so they work
    /// with focus on a button or nowhere.
    pub fn on_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if let Some(handled) = self.intercept_key(ev, tx) {
            return handled;
        }
        match ev.key {
            _ if self.screen == Screen::Vault && chord(ev, 'l') => {
                self.lock();
                true
            }
            #[cfg(target_os = "macos")]
            Key::Enter if matches!(self.screen, Screen::Installation(_)) => {
                self.recover_installation();
                true
            }
            Key::Enter if self.screen == Screen::Locked => {
                self.submit_unlock();
                true
            }
            _ if self.screen == Screen::Vault
                && self.panel.is_none()
                && rune_kit::shell::is_sidebar_toggle(ev) =>
            {
                self.sidebar.toggle();
                true
            }
            _ if self.screen == Screen::Vault && self.panel.is_none() => self.vault_key(ev, tx),
            _ if self.screen == Screen::Onboarding => crate::onboarding::key(self, ev, tx),
            _ => false,
        }
    }
}

/// ⌃1–⌃4: the rail's sections, in its order. Off macOS Ctrl is ⌘ too, so
/// these never reach ⌘1–⌘9's items there.
pub(crate) fn section_shortcut(ev: &KeyEvent) -> Option<Section> {
    if !ev.mods.ctrl || ev.mods.shift || ev.mods.alt {
        return None;
    }
    let digit = match &ev.key {
        Key::Command(c) => *c,
        Key::Text(t) => t.chars().next().filter(|_| t.chars().count() == 1)?,
        _ => return None,
    };
    let at = digit.to_digit(10)?.checked_sub(1)?;
    Section::ALL.get(at as usize).copied()
}

/// ⇧⌘⌫: Recently Deleted.
pub(crate) fn is_trash_shortcut(ev: &KeyEvent) -> bool {
    ev.key == Key::Backspace && ev.mods.cmd && ev.mods.shift && !ev.mods.alt && !ctrl(ev.mods)
}

pub(crate) fn is_question(ev: &KeyEvent) -> bool {
    matches!(&ev.key, Key::Text(t) if t == "?") && !ev.mods.cmd && !ev.mods.alt && !ctrl(ev.mods)
}

pub(crate) fn is_letter(ev: &KeyEvent, letter: &str) -> bool {
    matches!(&ev.key, Key::Text(t) if t == letter) && plain(ev)
}

pub(crate) fn safe_web_url(value: &str) -> Option<String> {
    web_address(value.trim(), true)
}

/// `value` as an address the browser may open, `https://` added when it has
/// no scheme (or always, for a bare domain): only http and https with a host,
/// so nothing else the system knows how to open (a `file:`, a custom app
/// scheme) is reached from a vault value.
fn web_address(value: &str, may_have_scheme: bool) -> Option<String> {
    if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let address = if value.contains("://") {
        if !may_have_scheme {
            return None;
        }
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    let parsed = url::Url::parse(&address).ok()?;
    (matches!(parsed.scheme(), "http" | "https") && parsed.host().is_some()).then_some(address)
}

#[cfg(test)]
mod tests {
    use super::{shown, web_address};

    #[test]
    fn bookkeeping_fields_are_not_shown() {
        assert!(!shown("login", "autofill-recipe"));
        assert!(shown("login", "password") && shown("login", "sign-in-with"));
        assert!(!shown("passkey", "credential-id"));
        assert!(shown("passkey", "rp-id"));
        assert!(shown("note", "autofill-recipe"));
    }

    #[test]
    fn only_web_addresses_open() {
        for (value, opens) in [
            ("github.com", "https://github.com"),
            ("https://github.com/login", "https://github.com/login"),
            ("http://router.local:8080/", "http://router.local:8080/"),
            ("HTTPS://Example.com", "HTTPS://Example.com"),
        ] {
            assert_eq!(web_address(value, true).as_deref(), Some(opens), "{value}");
        }
        for value in [
            "",
            "file:///etc/passwd",
            "file://localhost/Applications/Calculator.app",
            "javascript:alert(1)",
            "javascript://%0aalert(1)",
            "ftp://example.com",
            "x-apple.systempreferences://",
            "vscode://file/tmp/x",
            "smb://server/share",
            "https://",
            "https://exa mple.com",
            "https://example.com/\n",
        ] {
            assert_eq!(web_address(value, true), None, "{value:?}");
        }
        assert_eq!(
            web_address("example.com", false).as_deref(),
            Some("https://example.com")
        );
        assert_eq!(web_address("http://example.com", false), None);
    }
}
