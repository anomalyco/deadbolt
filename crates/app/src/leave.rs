//! Leaving the switcher's vault from Settings: "Leave vault…" signs this
//! device's removal, waits until another device has it, and deletes the
//! vault here; with no other device reachable it offers to delete here
//! anyway. A vault this device alone is in is "Delete vault…" instead, once
//! its name is typed. Either way the window moves to another vault, or to
//! the welcome screen when none is left.

use deadbolt_proto::daemon::{ErrorCode, Status, VaultInfo};
use rune::{El, Key, KeyEvent, TextEdit, TextStyle, Tx, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

use crate::daemon::{Failure, Job};
use crate::model::App;

/// The confirm open over the window, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Leave a vault others are in.
    Leave,
    /// Delete one this device alone is in.
    Delete,
}

#[derive(Default)]
pub struct Leave {
    pub ask: Option<Ask>,
    /// The vault it's about, by id.
    pub vault: Option<String>,
    /// Delete: the name typed.
    pub field: TextEdit,
    pub busy: bool,
    /// Leave: no other device took the removal; deleting here is offered.
    pub unreachable: bool,
    pub problem: Option<String>,
}

impl Leave {
    fn close(&mut self) {
        *self = Leave::default();
    }
}

/// Whether this device alone is in `vault`.
pub(crate) fn alone(vault: &VaultInfo) -> bool {
    vault.member && vault.members <= 1
}

impl App {
    /// Leave vault… or Delete vault…, for the switcher's vault.
    pub fn ask_leave(&mut self, tx: &mut Tx) {
        let Some(vault) = self.current_vault() else {
            return;
        };
        let ask = if alone(vault) {
            Ask::Delete
        } else {
            Ask::Leave
        };
        let id = vault.id.clone();
        self.leave = Leave {
            ask: Some(ask),
            vault: Some(id),
            ..Leave::default()
        };
        if ask == Ask::Delete {
            self.leave.field.focused = true;
            tx.focus("leave-field", false);
        }
    }

    pub fn close_leave(&mut self, tx: &mut Tx) {
        if self.leave.busy {
            return;
        }
        tx.instant();
        tx.blur();
        self.leave.close();
    }

    /// The vault the confirm is about, while the daemon still lists it.
    pub(crate) fn leaving(&self) -> Option<&VaultInfo> {
        let id = self.leave.vault.as_deref()?;
        self.status.as_ref()?.vaults.iter().find(|v| v.id == id)
    }

    /// Leave, Delete or Delete here anyway: whichever the confirm shows.
    pub fn confirm_leave(&mut self) {
        let l = &self.leave;
        let (Some(ask), Some(vault)) = (l.ask, l.vault.clone()) else {
            return;
        };
        if l.busy {
            return;
        }
        if ask == Ask::Delete && self.leaving().is_none_or(|v| l.field.text.trim() != v.name) {
            return;
        }
        let force = self.leave.unreachable;
        self.leave.busy = true;
        self.leave.problem = None;
        self.daemon.send(Job::VaultLeave {
            vault,
            force,
            delete: ask == Ask::Delete,
        });
    }

    pub(crate) fn on_vault_left(&mut self, result: Result<Status, Failure>, tx: &mut Tx) {
        match result {
            Ok(status) => {
                self.leave.close();
                tx.blur();
                self.forget_vault_choice();
                self.on_status(status, tx);
                self.switched();
            }
            Err(failure) if failure.locked() => {
                self.leave.close();
                self.on_locked(tx);
            }
            Err(failure) if failure.code == Some(ErrorCode::Unreachable) => {
                self.leave.busy = false;
                self.leave.unreachable = true;
            }
            Err(failure) => {
                self.leave.busy = false;
                self.leave.problem = Some(crate::onboarding::sentence(&failure.message));
            }
        }
    }

    /// The keys while the confirm shows, before anything behind it: Esc
    /// closes it, ↵ confirms, typing goes to Delete's field. `None` when
    /// it isn't open.
    pub(crate) fn leave_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        let ask = self.leave.ask?;
        let plain = crate::keys::plain(ev);
        match &ev.key {
            Key::Escape if plain => self.close_leave(tx),
            Key::Enter if plain => self.confirm_leave(),
            _ if crate::keys::chord(ev, 'l') || crate::keys::chord(ev, 'w') => return None,
            Key::Text(t)
                if ask == Ask::Delete
                    && !self.leave.field.focused
                    && !ev.mods.cmd
                    && !ev.mods.ctrl
                    && !ev.mods.alt =>
            {
                let field = &mut self.leave.field;
                field.focused = true;
                field.set_caret(field.text.len());
                field.insert(t);
                tx.focus("leave-field", false);
            }
            _ => {}
        }
        Some(true)
    }
}

/// The confirm over the window, if one is open.
pub fn sheet(s: &App, k: &Kit) -> Option<El> {
    let l = &s.leave;
    let ask = l.ask?;
    let name = s.leaving().map(|v| v.name.clone()).unwrap_or_default();
    let (title, body, label, busy) = match (ask, l.unreachable) {
        (Ask::Delete, _) => (
            format!("Delete {name}?"),
            "Its items are gone, unless synced to a store.",
            "Delete",
            "Deleting…",
        ),
        (Ask::Leave, false) => (
            format!("Leave {name}?"),
            "Its items stay on your other devices.",
            "Leave",
            "Leaving…",
        ),
        (Ask::Leave, true) => (
            format!("Leave {name}?"),
            "No other device is reachable.",
            "Delete here anyway",
            "Deleting…",
        ),
    };
    let ready = ask == Ask::Leave || l.field.text.trim() == name;
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .disabled(l.busy)
        .on_press_tx(|s: &mut App, tx| s.close_leave(tx))
        .build(k)
        .key("cancel")
        .focusable(false);
    let confirm = Button::new(if l.busy { busy } else { label })
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(l.busy || !ready)
        .on_press(|s: &mut App| s.confirm_leave())
        .build(k)
        .key("leave-now")
        .focusable(false);
    let field = (ask == Ask::Delete).then(|| {
        TextInput::new(&l.field)
            .placeholder(&name)
            .width(None)
            .height(32.0)
            .disabled(l.busy)
            .on_edit(|s: &mut App| &mut s.leave.field)
            .on_key(|s: &mut App, ev, tx| {
                ev.key == Key::Escape && s.leave_key(ev, tx).unwrap_or(false)
            })
            .on_submit(|s: &mut App, _| s.confirm_leave())
            .build(k)
            .key("leave-field")
            .label("Type the vault's name")
            .radius(8.0)
            .border(
                1.0,
                if k.dark {
                    k.light(0.08)
                } else {
                    k.dark_a(0.14)
                },
            )
            .mt(12.0)
    });
    let card = crate::devices::surface(k, "leave-sheet", 340.0)
        .role("alertdialog")
        .label(title.clone())
        .radius(14.0)
        .padding(16.0)
        .child(
            text(title)
                .key("title")
                .font(TextStyle::new(14.0, 600.0).lh(18.0))
                .color(k.c.text_strong)
                .px(4.0),
        )
        .child(
            text(body)
                .key("body")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .px(4.0)
                .pt(6.0),
        )
        .children(field)
        .children(l.problem.clone().map(|p| {
            text(p)
                .key("problem")
                .font(k.ty.text_small)
                .color(k.c.danger.fg)
                .wrap()
                .w_full()
                .px(4.0)
                .pt(10.0)
        }))
        .child({
            let (first, second) = if cfg!(target_os = "windows") {
                (confirm, cancel)
            } else {
                (cancel, confirm)
            };
            row()
                .key("foot")
                .w_full()
                .mt(16.0)
                .gap(8.0)
                .child(el().grow(1.0))
                .child(first)
                .child(second)
        });
    Some(
        crate::devices::scrim(k, "leave-over", card)
            .on_press_tx(|s: &mut App, tx| s.close_leave(tx)),
    )
}
