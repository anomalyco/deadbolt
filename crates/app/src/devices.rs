//! Devices, a section of the rail: this device, how many others share its
//! vaults, and Pair iPhone. ↵ or Space pairs an iPhone, Esc goes back to
//! Items, and typing searches there.

use rune::{El, Key, KeyEvent, Tx, col};
use rune_kit::Kit;

use crate::model::{App, Screen, VaultPane};
use crate::settings::view::{control_row, group, info};
use crate::view::theme::PAGE_W;
use crate::view::{LIST_EDGE, device_name, scroll_col};

impl App {
    /// Devices beside the rail, what the daemon says asked for again.
    pub fn open_devices(&mut self) {
        if self.screen != Screen::Vault || self.panel.is_some() {
            return;
        }
        if self.editing() || self.deleting() {
            return;
        }
        self.cancel_delete();
        self.import.hover = false;
        self.set_pane(VaultPane::Devices);
        self.nav = crate::keys::Nav::default();
        self.daemon.send(crate::daemon::Job::Status);
    }

    /// The keys while Devices shows: ↵ and Space on Pair iPhone, its one row
    /// that does something, and the rest as any page's (`page_key`).
    pub(crate) fn devices_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        let pair = crate::keys::plain(ev)
            && (ev.key == Key::Enter || matches!(&ev.key, Key::Text(t) if t == " "));
        if pair {
            self.nav.keyed = true;
            self.open_pair_iphone(tx);
            return true;
        }
        if crate::keys::step(ev, true).is_some() {
            tx.instant();
            self.nav.keyed = self.can_pair_iphone();
            return true;
        }
        self.page_key(ev, tx)
    }
}

/// The page: one card of this device and the others, then Pair iPhone.
pub fn page(s: &App, k: &Kit) -> El {
    let mut rows = Vec::new();
    if let Some(device) = device_name(s) {
        let peers = s.status.as_ref().map_or(0, |st| st.peers);
        let online = s.status.as_ref().map_or(0, |st| st.peers_online);
        let shares = match peers {
            0 => {
                "No other devices yet. Pair an iPhone below, or run `deadbolt join` on another Mac, then `deadbolt approve` here, in Terminal."
                    .to_owned()
            }
            1 => format!("Shares with 1 other device, {online} online."),
            n => format!("Shares with {n} other devices, {online} online."),
        };
        rows.push(info(k, "devices", device, &shares));
    }
    if s.can_pair_iphone() {
        let button = crate::settings::button("Pair…")
            .on_press_tx(|s: &mut App, tx| {
                s.nav.keyed = false;
                s.open_pair_iphone(tx);
            })
            .build(k)
            .key("pair-iphone-button")
            .focusable(false);
        rows.push(control_row(k, "pair-iphone", "iPhone", button, s.nav.keyed));
    }
    let body = col()
        .key("devices-col")
        .w_full()
        .max_w(PAGE_W)
        .gap(22.0)
        .children((!rows.is_empty()).then(|| group(k, "", rows)));
    col()
        .key("devices")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(crate::vault::toolbar_rule(k))
        .child(
            scroll_col("devices-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll_margin(LIST_EDGE)
                .child(
                    col()
                        .key("devices-page")
                        .w_full()
                        .items_center()
                        .px(40.0 - 14.0)
                        .pt(20.0)
                        .pb(32.0)
                        .child(body),
                ),
        )
}
