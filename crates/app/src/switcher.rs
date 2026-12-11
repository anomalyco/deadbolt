//! The rail's vault switcher: the vault Items, Recently Deleted, Devices,
//! Activity and Settings' first group show, and a menu of the others with
//! New vault… and Join a vault…, which open Devices' Create and Join. ⌃0
//! opens it. The choice is remembered across launches (`app-vault` beside
//! the daemon's config). The quick panel and autofill still search every
//! vault.

use std::path::PathBuf;

use deadbolt_proto::daemon::{ActivityEntry, VaultInfo};
use rune::{Color, El, KeyEvent, TextEdit, Tx, icon, row, text};
use rune_kit::{Kit, Menu, MenuItem};

use crate::daemon::Job;
use crate::devices::Mode;
use crate::model::{App, Screen, VaultPane};

#[derive(Default)]
pub struct Switcher {
    /// The vault chosen, by id; `None` until the first status says which.
    pub vault: Option<String>,
    /// The menu is open.
    pub open: bool,
    /// Where the choice is remembered (live runs only).
    pub file: Option<PathBuf>,
    /// Settings' Name field, the current vault's name while not typed in.
    pub name: TextEdit,
}

impl Switcher {
    /// The choice remembered from the last launch, kept in `file`.
    pub fn load(file: PathBuf) -> Switcher {
        let vault = std::fs::read_to_string(&file)
            .ok()
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty());
        Switcher {
            vault,
            file: Some(file),
            ..Switcher::default()
        }
    }
}

/// ⌃0: the vault menu, above ⌃1–⌃4's sections.
pub(crate) fn is_shortcut(ev: &KeyEvent) -> bool {
    if !ev.mods.ctrl || ev.mods.shift || ev.mods.alt {
        return false;
    }
    match &ev.key {
        rune::Key::Command(c) => *c == '0',
        rune::Key::Text(t) => t == "0",
        _ => false,
    }
}

impl App {
    /// The vault the window shows: the one chosen, else the default.
    pub fn current_vault(&self) -> Option<&VaultInfo> {
        let vaults = &self.status.as_ref()?.vaults;
        self.switcher
            .vault
            .as_deref()
            .and_then(|id| vaults.iter().find(|v| v.id == id))
            .or_else(|| vaults.iter().find(|v| v.default))
            .or_else(|| vaults.first())
    }

    /// Names `id` on the daemon requests from now on, and remembers it.
    pub(crate) fn remember_vault(&mut self, id: String) {
        self.daemon.set_vault(Some(id.clone()));
        if let Some(file) = self.switcher.file.clone() {
            // A choice that isn't remembered still holds for this launch.
            if self.daemon.is_live() {
                let bg_file = file.clone();
                let bg_id = id.clone();
                if !crate::worker::enqueue_disk_op(move || {
                    std::fs::write(&bg_file, &bg_id).ok();
                }) {
                    std::fs::write(&file, &id).ok();
                }
            } else {
                std::fs::write(&file, &id).ok();
            }
        }
        self.switcher.vault = Some(id);
    }

    /// Forgets the vault chosen (it was left): the next status picks the
    /// default, or the welcome screen when none is left.
    pub(crate) fn forget_vault_choice(&mut self) {
        if let Some(file) = self.switcher.file.clone() {
            if self.daemon.is_live() {
                let bg_file = file.clone();
                if !crate::worker::enqueue_disk_op(move || {
                    std::fs::remove_file(&bg_file).ok();
                }) {
                    std::fs::remove_file(&file).ok();
                }
            } else {
                std::fs::remove_file(&file).ok();
            }
        }
        self.switcher.vault = None;
        self.daemon.set_vault(None);
    }

    /// Shows the vault `id` instead.
    pub fn choose_vault(&mut self, id: &str) {
        self.switcher.open = false;
        if self.current_vault().is_some_and(|v| v.id == id) {
            return;
        }
        self.remember_vault(id.to_owned());
        self.sync_vault_name();
        self.switched();
    }

    /// What showed was the other vault's: ask this one.
    pub(crate) fn switched(&mut self) {
        if self.screen != Screen::Vault {
            return;
        }
        self.forget_items();
        self.list();
        self.devices.forget();
        self.on_devices_changed();
        self.on_trash_changed();
        self.activity.entries.clear();
        self.on_activity_changed();
    }

    /// A new status: a chosen vault that's gone falls back to the default,
    /// and the daemon is told which one the window shows. The quick panel
    /// keeps the default.
    pub(crate) fn sync_vault(&mut self) {
        if self.panel.is_some() {
            return;
        }
        let Some(current) = self.current_vault().map(|v| v.id.clone()) else {
            return;
        };
        if self.switcher.vault.as_deref() != Some(current.as_str()) {
            let had = self.switcher.vault.is_some();
            self.remember_vault(current);
            if had {
                self.switched();
            }
        }
        self.sync_vault_name();
    }

    fn sync_vault_name(&mut self) {
        if self.switcher.name.focused {
            return;
        }
        let name = self
            .current_vault()
            .map(|v| v.name.clone())
            .unwrap_or_default();
        self.switcher.name = TextEdit::new(&name);
    }

    pub fn toggle_vault_menu(&mut self) {
        self.switcher.open = !self.switcher.open;
    }

    /// New vault… or Join a vault…: Devices' flow for it.
    pub fn vault_flow(&mut self, mode: Mode, tx: &mut Tx) {
        self.switcher.open = false;
        self.open_devices();
        if self.pane == VaultPane::Devices {
            self.devices_mode(mode, tx);
        }
    }

    /// Settings' Name: ↵ renames the vault, Esc puts the name back.
    pub(crate) fn vault_name_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        if !crate::keys::plain(ev) {
            return false;
        }
        match ev.key {
            rune::Key::Enter => {
                self.rename_vault(tx);
                true
            }
            rune::Key::Escape => {
                self.switcher.name.focused = false;
                self.sync_vault_name();
                tx.blur();
                true
            }
            _ => false,
        }
    }

    fn rename_vault(&mut self, tx: &mut Tx) {
        self.switcher.name.focused = false;
        tx.blur();
        let Some(vault) = self.current_vault() else {
            return;
        };
        let name = self.switcher.name.text.trim().to_owned();
        if name.is_empty() || name == vault.name {
            self.sync_vault_name();
            return;
        }
        let vault = vault.id.clone();
        if let Some(v) = self
            .status
            .as_mut()
            .and_then(|s| s.vaults.iter_mut().find(|v| v.id == vault))
        {
            v.name = name.clone();
        }
        self.settings_error = None;
        self.daemon.send(Job::VaultRename { vault, name });
    }

    /// Whether Activity's `entry` belongs on the current vault's page: it
    /// names one of its items, or none at all.
    pub(crate) fn in_vault(&self, entry: &ActivityEntry) -> bool {
        let Some(current) = self.current_vault() else {
            return true;
        };
        entry.items.is_empty()
            || entry.items.iter().any(|i| match &i.vault {
                Some(v) => *v == current.id || *v == current.name,
                None => current.default,
            })
    }
}

/// The switcher's line at the top of the rail, and its menu in `layer`.
pub(crate) fn view(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let name = s
        .current_vault()
        .map(|v| v.name.clone())
        .unwrap_or_default();
    let open = s.switcher.open;
    let trigger = row()
        .key("vault-switcher")
        .role("button")
        .label(format!("Vault: {name}"))
        .focusable(false)
        .w_full()
        .h(32.0)
        .px(12.0)
        .gap(6.0)
        .center_y()
        .radius(6.0)
        .continuous_corners()
        .fill(if open { k.c.hover } else { Color::TRANSPARENT })
        .hover(k.c.hover)
        .on_press_tx(|s: &mut App, tx| {
            tx.instant();
            s.toggle_vault_menu();
        })
        .child(
            text(name)
                .key("vault-name")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
        .child(
            icon(k.glyph.chevron_down, 12.0)
                .key("chevron")
                .color(k.c.icon_muted),
        );
    let current = s.current_vault().map(|v| v.id.clone());
    let mut menu = Menu::new("vaults")
        .label("Vaults")
        .trigger(trigger)
        .open(open)
        .min_width(200.0)
        .on_close(|s: &mut App| s.switcher.open = false);
    for v in s.status.iter().flat_map(|st| &st.vaults) {
        let id = v.id.clone();
        menu = menu.item(
            MenuItem::new(v.name.clone())
                .key(format!("vault-{}", v.id))
                .checked(current.as_deref() == Some(v.id.as_str()))
                .on_select(move |s: &mut App| s.choose_vault(&id)),
        );
    }
    menu.separator()
        .item(
            MenuItem::new("New vault…")
                .key("new-vault")
                .on_select_tx(|s: &mut App, tx: &mut Tx| s.vault_flow(Mode::Create, tx)),
        )
        .item(
            MenuItem::new("Join a vault…")
                .key("join-vault")
                .on_select_tx(|s: &mut App, tx: &mut Tx| s.vault_flow(Mode::Join, tx)),
        )
        .build(k, layer)
}
