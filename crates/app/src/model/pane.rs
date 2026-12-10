//! What the vault shows beside the rail: one pane at a time, so two can
//! never be open together. Every view, key and drop check reads `App::pane`.
//! The rail lists the panes as sections (`Section`), and ⌃1–⌃4 go to them.
//! Recently Deleted is in Items, in the item page's place.

use crate::model::{App, Screen};

/// The pane beside the rail. Devices, Activity and Settings fill it;
/// Recently Deleted and the import view take the item page's place; the
/// install page covers the whole vault.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultPane {
    /// The selected item (or the list's empty state).
    #[default]
    Item,
    /// ⌘,
    Settings,
    /// Recently Deleted (⇧⌘⌫).
    Trash,
    /// This device, the others, and Pair iPhone (`devices`).
    Devices,
    /// What callers asked the vaults for (`activity`).
    Activity,
    /// The command installer's page.
    Install,
    /// Import Passwords… (⇧⌘I, or an export dropped on the window).
    Import,
}

impl VaultPane {
    /// Recently Deleted takes the item page's place and its toolbar, and
    /// Devices, Activity and Settings the list's too; the item, the import
    /// view and the install page don't.
    pub fn replaces_item(self) -> bool {
        matches!(
            self,
            VaultPane::Settings | VaultPane::Trash | VaultPane::Devices | VaultPane::Activity
        )
    }

    /// The rail's section this pane is in.
    pub fn section(self) -> Section {
        match self {
            VaultPane::Item | VaultPane::Import | VaultPane::Install | VaultPane::Trash => {
                Section::Items
            }
            VaultPane::Devices => Section::Devices,
            VaultPane::Activity => Section::Activity,
            VaultPane::Settings => Section::Settings,
        }
    }

    /// Whether this pane takes the search away: Recently Deleted, Devices,
    /// Activity, Settings and the install page own the keys, while the item and the
    /// import view leave the search usable.
    pub fn blocks_search(self) -> bool {
        self.replaces_item() || self == VaultPane::Install
    }
}

impl App {
    /// Switches the vault's pane, tidying up the one it leaves. The only
    /// place `pane` changes, apart from scenes and tests.
    pub(crate) fn set_pane(&mut self, pane: VaultPane) {
        if pane == VaultPane::Install && self.installer.is_none() {
            return;
        }
        if self.pane == pane {
            return;
        }
        // ⌘K's card sat over the pane that's going (a menu's Settings…, a
        // dropped export): it goes too.
        if self.nav.palette.is_some() {
            self.close_palette();
        }
        // The sidebar's search belongs to the item list: a pane that takes
        // the keys takes its caret too, so nothing looks like it's typing
        // while Space acts on a row behind the pane.
        if pane.blocks_search() {
            self.search.focused = false;
        }
        match std::mem::replace(&mut self.pane, pane) {
            VaultPane::Item => {}
            // Its file, preview and notice go with it, so nothing of it stays
            // behind the next pane; an import already confirmed runs on.
            VaultPane::Import => {
                self.drop_import();
            }
            VaultPane::Settings => {
                self.nav.row = 0;
                self.nav.keyed = false;
                self.nav.menu = None;
                self.hotkey.recorder.cancel();
                self.hotkey.reset_error = None;
            }
            VaultPane::Trash => self.trash.forget(),
            // A code shown for Add device stops working with the page.
            VaultPane::Devices => {
                if self.devices.mode == crate::devices::Mode::Add {
                    self.devices.close();
                }
            }
            VaultPane::Activity => self.activity.forget(),
            // Having seen the page answers the vault's offer.
            VaultPane::Install => {
                if let Some(installer) = &mut self.installer {
                    installer.dismiss();
                }
            }
        }
    }

    /// Back to the item when `pane` is the one showing.
    pub(crate) fn close_pane(&mut self, pane: VaultPane) {
        if self.pane == pane {
            self.set_pane(VaultPane::Item);
        }
    }

    pub fn settings_open(&self) -> bool {
        self.pane == VaultPane::Settings
    }

    pub fn trash_open(&self) -> bool {
        self.pane == VaultPane::Trash
    }

    pub fn activity_open(&self) -> bool {
        self.pane == VaultPane::Activity
    }

    pub fn devices_open(&self) -> bool {
        self.pane == VaultPane::Devices
    }

    /// A section of the rail, pressed or ⌃1–⌃4: Items puts the keys back in
    /// the search (Recently Deleted gives way to the item), and the others
    /// open as their own shortcuts do.
    pub(crate) fn open_section(&mut self, section: Section) {
        if section == Section::Items {
            if self.pane.replaces_item() {
                self.set_pane(VaultPane::Item);
            }
            self.search.focused = true;
            return;
        }
        if self.pane.section() == section {
            return;
        }
        match section {
            Section::Items => {}
            Section::Devices => self.open_devices(),
            Section::Activity => self.open_activity(),
            Section::Settings => self.open_settings(),
        }
    }

    /// The install page is showing in place of the vault.
    pub fn installing(&self) -> bool {
        self.screen == Screen::Vault && self.pane == VaultPane::Install
    }

    /// The detail pane shows the import view rather than an item: it's the
    /// pane, or a file is being chosen, read, previewed or imported. A drag
    /// over the window shows it too, while it lasts (`App::drop_hovering`).
    pub fn import_showing(&self) -> bool {
        self.pane == VaultPane::Import || self.import.phase != crate::import::Phase::Idle
    }
}

/// A section of the rail, in its order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Items,
    Devices,
    Activity,
    Settings,
}

impl Section {
    /// The rail's order, which ⌃1–⌃4 follow.
    pub const ALL: [Section; 4] = [
        Section::Items,
        Section::Devices,
        Section::Activity,
        Section::Settings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Section::Items => "Items",
            Section::Devices => "Devices",
            Section::Activity => "Activity",
            Section::Settings => "Settings",
        }
    }
}
