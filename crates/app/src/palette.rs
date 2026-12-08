//! ⌘K: a search over what you can do with the selected item, then
//! everywhere, centred over the window. Typing filters the actions, best
//! match first (`rank`); ↑↓ move, ↵ runs, and every action's own chord
//! (⌘E, ⇧↵, ⌘L…) still works while typing. Esc clears what's typed, then
//! closes; ⌘K again closes at once. The quick panel's has only what it can
//! do: copy, open and go to Deadbolt.

pub mod rank;
pub mod tags;
mod view;

use rune::{Key, KeyEvent, TextEdit, Tx};

use crate::keys::{chord, plain};
use crate::model::{App, VaultPane, copy_label, has_code, is_secret};

pub use view::view;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Copy,
    Username,
    Code,
    Show,
    Open,
    Favorite,
    Edit,
    Delete,
    FilterTag,
    New,
    Security,
    Import,
    Trash,
    Settings,
    Lock,
    /// The quick panel's way to the main window.
    Window,
}

impl Action {
    pub fn key(self) -> &'static str {
        match self {
            Action::Copy => "copy",
            Action::Username => "username",
            Action::Code => "code",
            Action::Show => "show",
            Action::Open => "open",
            Action::Favorite => "favorite",
            Action::Edit => "edit",
            Action::Delete => "delete",
            Action::FilterTag => "filter-tag",
            Action::New => "new",
            Action::Security => "security",
            Action::Import => "import",
            Action::Trash => "trash",
            Action::Settings => "settings",
            Action::Lock => "lock",
            Action::Window => "window",
        }
    }

    fn keys(self) -> &'static [&'static str] {
        match self {
            Action::Copy => &["↵"],
            Action::Username => &["⇧", "↵"],
            Action::Code => &["⌥", "↵"],
            Action::Show => &[],
            Action::Open => &["O"],
            Action::Favorite => &["⌘", "D"],
            Action::Edit => &["⌘", "E"],
            Action::Delete => &["⌘", "⌫"],
            Action::FilterTag => &[],
            Action::New => &["⌘", "N"],
            Action::Security => &["⇧", "⌘", "H"],
            Action::Import => &["⇧", "⌘", "I"],
            Action::Trash => &["⇧", "⌘", "⌫"],
            Action::Settings => &["⌘", ","],
            Action::Lock => &["⌘", "L"],
            Action::Window => &[],
        }
    }

    /// Other words people reach for, which the search matches too.
    pub fn aliases(self) -> &'static [&'static str] {
        match self {
            Action::Copy => &["password", "passwd", "pw", "secret"],
            Action::Username => &["user", "login", "email"],
            Action::Code => &["totp", "2fa", "otp", "mfa", "code"],
            Action::Show => &["reveal", "hide"],
            Action::Open => &["website", "url", "site", "browser", "link"],
            Action::Favorite => &["star", "unfavorite", "pin"],
            Action::Edit => &["change", "modify", "rename"],
            Action::Delete => &["remove", "erase"],
            Action::FilterTag => &["tag", "tags", "#"],
            Action::New => &["add", "create"],
            Action::Security => &["health", "risk", "breach", "weak", "reused", "audit"],
            Action::Import => &["csv", "migrate"],
            Action::Trash => &["trash", "bin", "deleted", "restore", "recover"],
            Action::Settings => &["prefs", "preferences", "options"],
            Action::Lock => &["logout", "sign out"],
            Action::Window => &["main", "window", "app"],
        }
    }

    /// Whether the action acts on the selected item (its group in the list).
    fn on_item(self) -> bool {
        matches!(
            self,
            Action::Copy
                | Action::Username
                | Action::Code
                | Action::Show
                | Action::Open
                | Action::Favorite
                | Action::Edit
                | Action::Delete
        )
    }
}

/// The selected item's first secret, which Show shows.
fn secret(s: &App) -> Option<(String, bool)> {
    let f = s
        .shown_fields()
        .into_iter()
        .find(|f| is_secret(&f.kind) && f.kind != "otp")?;
    let shown = s.revealed.iter().any(|r| r == &f.name);
    Some((f.name.clone(), shown))
}

/// What ⌘K offers now, in order: the item's (Delete last of them), then the
/// window's.
pub fn actions(s: &App) -> Vec<Action> {
    let mut list = Vec::new();
    let item = s.selected_item();
    if item.is_some() {
        if s.enter_hint().is_some() {
            list.push(Action::Copy);
        }
        if s.has_username() {
            list.push(Action::Username);
        }
        if has_code(s) {
            list.push(Action::Code);
        }
        if s.panel.is_none() && secret(s).is_some() {
            list.push(Action::Show);
        }
        if s.site().is_some() {
            list.push(Action::Open);
        }
    }
    if s.panel.is_some() {
        list.push(Action::Window);
        return list;
    }
    // Favorite, Edit and Delete act on the item page only: another pane has
    // the item's place, so offering them there would be a promise it breaks.
    let on_item = s.pane == VaultPane::Item;
    if item.is_some() && on_item {
        list.push(Action::Favorite);
    }
    if item.is_some_and(|i| crate::edit::editable(&i.kind)) && s.detail.is_some() && on_item {
        list.push(Action::Edit);
    }
    if item.is_some() && on_item {
        list.push(Action::Delete);
    }
    if s.items.iter().any(|i| !i.tags.is_empty()) {
        list.push(Action::FilterTag);
    }
    list.extend([
        Action::New,
        Action::Security,
        Action::Import,
        Action::Trash,
        Action::Settings,
        Action::Lock,
    ]);
    list
}

/// What ⌘K lists for what's typed: every action in order, or the ones it
/// names, best first (ties keep their order).
pub fn shown(s: &App) -> Vec<Action> {
    let all = actions(s);
    let query = s.palette_query.text.trim();
    if query.is_empty() {
        return all;
    }
    let mut found: Vec<(u32, Action)> = all
        .into_iter()
        .filter_map(|a| rank::score(query, &label(s, a), a.aliases()).map(|n| (n, a)))
        .collect();
    found.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    found.into_iter().map(|(_, a)| a).collect()
}

/// What a row says.
pub fn label(s: &App, a: Action) -> String {
    match a {
        Action::Copy => s
            .selected_item()
            .map_or("Copy", |i| copy_label(&i.kind))
            .to_owned(),
        Action::Username => "Copy username".into(),
        Action::Code => "Copy one-time code".into(),
        Action::Show => match secret(s) {
            Some((name, shown)) => {
                let noun = crate::model::field_words(&name);
                format!("{} {noun}", if shown { "Hide" } else { "Show" })
            }
            None => "Show".into(),
        },
        Action::Open => match s.site() {
            Some(url) => {
                let host = url.split("://").nth(1).unwrap_or(&url);
                format!("Open {}", host.trim_end_matches('/'))
            }
            None => "Open website".into(),
        },
        Action::Favorite => {
            if s.selected_item().is_some_and(|i| i.favorite) {
                "Unfavorite".into()
            } else {
                "Favorite".into()
            }
        }
        Action::Edit => "Edit".into(),
        Action::Delete => "Delete…".into(),
        Action::FilterTag => "Filter by tag…".into(),
        Action::New => "New item".into(),
        Action::Security => match s.health.risk_count() {
            0 => "Security".into(),
            1 => "Security (1 risk)".into(),
            n => format!("Security ({n} risks)"),
        },
        Action::Import => "Import passwords…".into(),
        Action::Trash => "Recently deleted".into(),
        Action::Settings => "Settings".into(),
        Action::Lock => "Lock".into(),
        Action::Window => "Open Deadbolt".into(),
    }
}

impl App {
    /// ⌘K: its search takes the keys, empty, on the first row.
    pub fn open_palette(&mut self) {
        if actions(self).is_empty() {
            return;
        }
        self.nav.palette = Some(0);
        self.nav.palette_tags = false;
        self.nav.sheet = false;
        self.palette_query.clear();
        self.palette_query.focused = true;
        self.search.focused = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
    }

    pub fn close_palette(&mut self) {
        self.nav.palette = None;
        self.nav.palette_tags = false;
        self.palette_query.clear();
        self.palette_query.focused = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
    }

    /// Esc, ⌘K or a press beside the card: closed, with the keys back
    /// where they were before ⌘K: the search, or the field ⇥ moved into.
    pub fn dismiss_palette(&mut self) {
        self.close_palette();
        self.search.focused = self.nav.field.is_none();
    }

    /// What's typed changed: back to the best match, scrolled to.
    pub fn palette_filtered(&mut self, tx: &mut Tx) {
        if self.nav.palette.is_some() {
            self.nav.palette = Some(0);
            if let Some(a) = shown(self).first() {
                tx.scroll_into_view(format!("action-{}", a.key()));
            }
        }
    }

    /// Keys in ⌘K's search, before it edits: `true` when handled, `false`
    /// to let the field type (letters, ⌫, ←→, ⌘A, a paste).
    pub(crate) fn palette_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        // A key queued behind the one that opened the tags, before focus
        // moved to their search, is theirs.
        if self.nav.palette_tags {
            return self.palette_tags_window_key(ev, tx);
        }
        let list = shown(self);
        let last = list.len().saturating_sub(1);
        let at = self.nav.palette.unwrap_or(0).min(last);
        let typed = !self.palette_query.text.is_empty();
        if chord(ev, 'k') {
            self.dismiss_palette();
        } else if chord(ev, 'l') {
            tx.blur();
            self.close_palette();
            self.lock();
        } else if ev.key == Key::Escape {
            if typed {
                self.palette_query.clear();
                self.palette_filtered(tx);
            } else {
                self.dismiss_palette();
            }
        } else if let Some(by) = arrow(ev) {
            if !list.is_empty() {
                let next = (at as isize + by).clamp(0, last as isize) as usize;
                self.nav.palette = Some(next);
                tx.scroll_into_view(format!("action-{}", list[next].key()));
            }
        } else if ev.key == Key::Enter && plain(ev) {
            if let Some(&a) = list.get(at) {
                self.run(a, tx);
            }
        } else if ev.key == Key::Tab {
            // The card keeps the keys: ⇥ goes nowhere behind it.
        } else if let Some(a) = shortcut_action(ev) {
            // ⌘⌫ deletes what's typed while there is some, as in any field.
            if a == Action::Delete && typed {
                return false;
            }
            if actions(self).contains(&a) {
                self.run(a, tx);
            }
        } else {
            return false;
        }
        true
    }

    /// ⌘K's keys when they reach the window rather than its search (focus
    /// on its way there, or nowhere): the palette takes every key, and one
    /// that would type types into its search.
    pub(crate) fn palette_window_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if self.nav.palette_tags {
            return self.palette_tags_window_key(ev, tx);
        }
        if self.palette_key(ev, tx) || self.nav.palette.is_none() {
            return true;
        }
        if type_into(&mut self.palette_query, ev) {
            self.palette_filtered(tx);
        }
        self.palette_query.focused = true;
        true
    }

    /// Runs an action and closes the palette (or opens `Filter by tag…`).
    /// The search has the keys again first, as before ⌘K; an action that
    /// wants them elsewhere (Edit, Settings) moves them on.
    pub fn run(&mut self, a: Action, tx: &mut Tx) {
        if a == Action::FilterTag {
            self.open_tag_palette();
            return;
        }
        self.dismiss_palette();
        self.run_closed(a, tx);
        // The card's search is gone: with nothing asking for the keys
        // (Settings, Security, Recently deleted, a lock) they go nowhere,
        // rather than to whatever button behind it Rune would rescue them to.
        if !self.search.focused && !self.editing() {
            tx.blur();
        }
    }

    fn run_closed(&mut self, a: Action, tx: &mut Tx) {
        match a {
            Action::Copy => self.copy_selected(self.primary_field(), tx),
            Action::Username => self.copy_selected("username", tx),
            Action::Code => self.copy_selected("otp", tx),
            Action::Show => {
                if let Some((name, _)) = secret(self) {
                    self.toggle_reveal(&name);
                }
            }
            Action::Open => self.open_site(tx),
            Action::Favorite => self.toggle_favorite(tx),
            Action::Edit => self.edit_selected(),
            Action::Delete => self.ask_delete(),
            Action::FilterTag => {}
            Action::New => {
                self.close_security();
                self.new_item();
            }
            Action::Security => self.open_security(),
            Action::Import => {
                self.close_security();
                self.show_import();
            }
            Action::Trash => self.open_trash(),
            Action::Settings => self.open_settings(),
            Action::Lock => self.lock(),
            Action::Window => self.open_main(tx),
        }
    }
}

/// What would type into a field types into `edit` (its keys reached the
/// window instead): text, ⌫ and ⌘⌫. True when it changed.
pub(crate) fn type_into(edit: &mut TextEdit, ev: &KeyEvent) -> bool {
    let mods = ev.mods;
    match &ev.key {
        Key::Text(t) if !mods.cmd && !mods.ctrl && !mods.alt => edit.insert(t),
        Key::Backspace if plain(ev) || (mods.cmd && !mods.shift && !mods.alt && !mods.ctrl) => {
            let mut text = edit.text.clone();
            if mods.cmd {
                text.clear();
            } else {
                text.pop();
            }
            edit.replace_text(text);
        }
        _ => return false,
    }
    true
}

/// ↑ and ↓: -1, 1 or none. Letters type into the search, so J and K don't.
fn arrow(ev: &KeyEvent) -> Option<isize> {
    match &ev.key {
        Key::Up if plain(ev) => Some(-1),
        Key::Down if plain(ev) => Some(1),
        _ => None,
    }
}

/// An action's own chord. No plain letter: those type into the search.
fn shortcut_action(ev: &KeyEvent) -> Option<Action> {
    if crate::keys::is_trash_shortcut(ev) {
        return Some(Action::Trash);
    }
    match &ev.key {
        Key::Enter if !ev.mods.cmd && !ev.mods.ctrl => match (ev.mods.shift, ev.mods.alt) {
            (true, false) => Some(Action::Username),
            (false, true) => Some(Action::Code),
            _ => None,
        },
        Key::Backspace if ev.mods.cmd && !ev.mods.shift && !ev.mods.alt && !ev.mods.ctrl => {
            Some(Action::Delete)
        }
        _ if chord(ev, 'o') => Some(Action::Open),
        _ if chord(ev, 'd') => Some(Action::Favorite),
        _ if chord(ev, 'e') => Some(Action::Edit),
        _ if chord(ev, 'n') => Some(Action::New),
        _ if crate::health::is_shortcut(ev) => Some(Action::Security),
        _ if crate::import::is_shortcut(ev) => Some(Action::Import),
        _ if chord(ev, ',') => Some(Action::Settings),
        _ => None,
    }
}
