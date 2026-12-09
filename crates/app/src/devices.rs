//! Devices, a section of the rail: the vault's devices, each online or when
//! it was last seen, and Add device, which approves a new one by the code it
//! shows. A quiet Vaults… under them joins another device's vault (this
//! device shows the code) or creates one (its recovery kit is saved as
//! onboarding saves it). ↑↓ move, ↵ acts, Esc steps back.

pub mod worker;

use deadbolt_client::Paths;
use deadbolt_proto::daemon::{Command, DeviceInfo, Reply};
use rune::{Color, El, Key, KeyEvent, TextEdit, TextStyle, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};
use zeroize::Zeroizing;

use crate::daemon::{Done, Failure, Job};
use crate::model::{App, Screen, VaultPane};
use crate::onboarding::worker::{Progress, Worker as VaultWorker};
use crate::settings::view::group;
use crate::view::theme::{FACT, PAGE_W};
use crate::view::{LIST_EDGE, scroll_col};

/// What the page shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// The devices, Add device and Vaults….
    #[default]
    List,
    /// A code typed from the new device, to approve.
    Add,
    /// Join a vault, or create one.
    Vaults,
    /// This device's code, waiting for a device in the vault to approve it.
    Join,
    /// A new vault's name.
    Create,
}

pub struct Devices {
    /// The default vault's devices, this one first.
    pub list: Vec<DeviceInfo>,
    pub loaded: bool,
    pub error: Option<String>,
    pub mode: Mode,
    /// The row the keys are on, in List and Vaults.
    pub row: usize,
    /// The new device's code (Add): one-time, and cleared on leaving.
    pub code: TextEdit,
    /// A new vault's name (Create).
    pub name: TextEdit,
    /// Approving, creating or joining is under way.
    pub busy: bool,
    /// Why the last one failed.
    pub problem: Option<String>,
    /// What just finished: "Added studio", "Joined work".
    pub done: Option<String>,
    /// This device's code while joining.
    pub join_code: Option<Zeroizing<String>>,
    /// The vault on its way, once a device in it approved this one.
    pub joining: Option<String>,
    pub approver: worker::Worker,
    pub vaults: VaultWorker,
    /// Tells the current list from older ones.
    list_seq: u64,
    /// Tells the current approval or vault request from older ones.
    seq: u64,
}

impl Default for Devices {
    fn default() -> Self {
        Devices {
            list: Vec::new(),
            loaded: false,
            error: None,
            mode: Mode::List,
            row: 0,
            code: TextEdit::new(""),
            name: TextEdit::new(""),
            busy: false,
            problem: None,
            done: None,
            join_code: None,
            joining: None,
            approver: worker::Worker::offline(),
            vaults: VaultWorker::offline(),
            list_seq: 0,
            seq: 0,
        }
    }
}

impl Devices {
    /// Back to the list, hanging up whatever was under way.
    pub(crate) fn leave(&mut self) {
        self.approver.cancel();
        self.vaults.cancel();
        self.seq += 1;
        self.mode = Mode::List;
        self.row = 0;
        self.code = TextEdit::new("");
        self.name = TextEdit::new("");
        self.busy = false;
        self.problem = None;
        self.join_code = None;
        self.joining = None;
    }

    /// Forgets the list too: the vault locked.
    pub(crate) fn forget(&mut self) {
        self.leave();
        self.list.clear();
        self.loaded = false;
        self.error = None;
        self.done = None;
    }

    /// The rows the keys move between in this mode.
    fn rows(&self) -> usize {
        match self.mode {
            Mode::List | Mode::Vaults => 2,
            Mode::Add | Mode::Join | Mode::Create => 0,
        }
    }
}

impl App {
    /// Devices beside the rail, its devices asked for again.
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
        self.devices.done = None;
        self.daemon.send(Job::Status);
        self.load_devices();
    }

    fn load_devices(&mut self) {
        self.devices.list_seq += 1;
        self.daemon.send(Job::Devices {
            seq: self.devices.list_seq,
        });
    }

    /// A device joined or left: an open page asks again.
    pub(crate) fn on_devices_changed(&mut self) {
        if self.devices_open() {
            self.load_devices();
        }
    }

    pub(crate) fn on_devices(
        &mut self,
        seq: u64,
        result: Result<Vec<DeviceInfo>, Failure>,
        tx: &mut Tx,
    ) {
        if !self.devices_open() || seq != self.devices.list_seq {
            return;
        }
        match result {
            Ok(list) => {
                self.devices.list = list;
                self.devices.loaded = true;
                self.devices.error = None;
            }
            Err(failure) if failure.locked() => self.on_locked(tx),
            Err(failure) => self.devices.error = Some(failure.message),
        }
    }

    /// Opens `mode`, the keys on its first row (or in its field).
    pub fn devices_mode(&mut self, mode: Mode, tx: &mut Tx) {
        let d = &mut self.devices;
        d.leave();
        d.mode = mode;
        d.done = None;
        match mode {
            Mode::Add => {
                d.code.focused = true;
                tx.focus("device-code", false);
            }
            Mode::Create => {
                d.name.focused = true;
                tx.focus("vault-name", false);
            }
            Mode::Join => self.join_vault(),
            Mode::List | Mode::Vaults => {}
        }
    }

    /// Approves the device showing the typed code.
    pub fn approve_device(&mut self) {
        let d = &mut self.devices;
        let code = d.code.text.trim().to_owned();
        if d.busy || code.is_empty() {
            return;
        }
        d.busy = true;
        d.problem = None;
        d.seq += 1;
        d.approver.approve(d.seq, code);
    }

    /// Creates a vault by the typed name.
    pub fn create_vault(&mut self) {
        let d = &mut self.devices;
        let name = d.name.text.trim().to_owned();
        if d.busy || name.is_empty() {
            return;
        }
        d.busy = true;
        d.problem = None;
        d.seq += 1;
        d.vaults.create(d.seq, None, name);
    }

    /// Shows this device's code and waits for a device in the vault.
    fn join_vault(&mut self) {
        let d = &mut self.devices;
        d.busy = true;
        d.seq += 1;
        d.vaults.join(d.seq, None);
    }

    /// Applies the approval's and the vault requests' progress.
    pub(crate) fn poll_devices(&mut self, now: f64, tx: &mut Tx) -> bool {
        let mut changed = false;
        for approved in self.devices.approver.drain() {
            if approved.seq != self.devices.seq || self.devices.mode != Mode::Add {
                continue;
            }
            changed = true;
            self.devices.busy = false;
            match approved.result {
                Ok(device) => {
                    let name = device_label(&device);
                    self.devices.leave();
                    self.devices.done = Some(format!("Added {name}"));
                    self.load_devices();
                }
                Err(failure) if failure.locked() => self.on_locked(tx),
                Err(failure) => self.devices.problem = Some(sentence(&failure.message)),
            }
        }
        let (progress, _) = self.devices.vaults.drain(now);
        for (seq, p) in progress {
            if seq.is_some_and(|seq| seq != self.devices.seq) {
                continue;
            }
            changed = true;
            self.on_vault_progress(p, now, tx);
        }
        if changed {
            tx.animated();
        }
        changed
    }

    fn on_vault_progress(&mut self, progress: Progress, now: f64, tx: &mut Tx) {
        let d = &mut self.devices;
        match progress {
            Progress::Code(code) if d.mode == Mode::Join => d.join_code = Some(code),
            Progress::Paired { vault, .. } if d.mode == Mode::Join => {
                d.join_code = None;
                d.joining = Some(vault);
            }
            Progress::Joined(result) if d.mode == Mode::Join => match result {
                Ok(vault) => {
                    d.leave();
                    d.done = Some(format!("Joined {}", vault.name));
                    self.daemon.send(Job::Status);
                    self.refresh();
                    self.load_devices();
                }
                Err(failure) if failure.locked() => self.on_locked(tx),
                Err(failure) => {
                    d.busy = false;
                    d.join_code = None;
                    d.joining = None;
                    d.problem = Some(sentence(&failure.message));
                }
            },
            Progress::Created(result) if d.mode == Mode::Create => match result {
                Ok(created) => {
                    d.leave();
                    self.save_created(created, now);
                }
                Err(failure) if failure.locked() => self.on_locked(tx),
                Err(failure) => {
                    d.busy = false;
                    d.problem = Some(sentence(&failure.message));
                }
            },
            _ => {}
        }
    }

    /// The keys while Devices shows, with no field holding them: ↑↓ move,
    /// ↵ and Space act, Esc steps back, and typing goes to the mode's field
    /// (or, on the list, to Items' search).
    pub(crate) fn devices_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        let mode = self.devices.mode;
        if let Some(by) = crate::keys::step(ev, mode != Mode::Add && mode != Mode::Create) {
            let rows = self.devices.rows();
            if rows > 0 {
                tx.instant();
                if self.nav.keyed {
                    let at = self.devices.row as isize + by;
                    self.devices.row = at.clamp(0, rows as isize - 1) as usize;
                }
                self.nav.keyed = true;
            }
            return true;
        }
        let act = crate::keys::plain(ev)
            && (ev.key == Key::Enter || matches!(&ev.key, Key::Text(t) if t == " "));
        match mode {
            Mode::List | Mode::Vaults if act => {
                self.nav.keyed = true;
                self.devices_act(tx);
                true
            }
            Mode::List => self.page_key(ev, tx),
            _ if ev.key == Key::Escape && crate::keys::plain(ev) => {
                tx.instant();
                self.devices_back(tx);
                true
            }
            Mode::Add | Mode::Create => self.device_field_key(ev, tx),
            Mode::Vaults | Mode::Join => true,
        }
    }

    /// Keys in the code or name field: ↵ submits, Esc steps back, and
    /// typing with the field unfocused puts it there.
    pub(crate) fn device_field_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        let plain = crate::keys::plain(ev);
        match &ev.key {
            Key::Enter if plain => {
                match self.devices.mode {
                    Mode::Add => self.approve_device(),
                    Mode::Create => self.create_vault(),
                    _ => {}
                }
                true
            }
            Key::Escape if plain => {
                tx.instant();
                self.devices_back(tx);
                true
            }
            Key::Text(t) if !ev.mods.cmd && !ev.mods.ctrl && !ev.mods.alt => {
                let (field, key) = match self.devices.mode {
                    Mode::Add => (&mut self.devices.code, "device-code"),
                    Mode::Create => (&mut self.devices.name, "vault-name"),
                    _ => return false,
                };
                if field.focused {
                    return false;
                }
                field.focused = true;
                field.set_caret(field.text.len());
                field.insert(t);
                tx.focus(key, false);
                true
            }
            _ => false,
        }
    }

    /// The row the keys are on, acted on.
    fn devices_act(&mut self, tx: &mut Tx) {
        let next = match (self.devices.mode, self.devices.row) {
            (Mode::List, 0) => Mode::Add,
            (Mode::List, _) => Mode::Vaults,
            (Mode::Vaults, 0) => Mode::Join,
            (Mode::Vaults, _) => Mode::Create,
            _ => return,
        };
        self.devices_mode(next, tx);
    }

    /// Esc: a flow steps back to where it came from, the list to Items.
    fn devices_back(&mut self, tx: &mut Tx) {
        let back = match self.devices.mode {
            Mode::List => return self.open_section(crate::model::Section::Items),
            Mode::Join | Mode::Create => Mode::Vaults,
            Mode::Add | Mode::Vaults => Mode::List,
        };
        tx.blur();
        self.devices_mode(back, tx);
    }
}

pub(crate) async fn list(paths: &Paths, seq: u64) -> Done {
    let result = crate::daemon::call(paths, Command::Devices { vault: None }, |r| match r {
        Reply::Devices { devices } => Some(devices),
        _ => None,
    })
    .await;
    Done::Devices { seq, result }
}

/// A device's name, else the start of its id.
fn device_label(device: &DeviceInfo) -> String {
    device
        .name
        .clone()
        .unwrap_or_else(|| device.id.chars().take(8).collect())
}

/// Where a device is: this one, online, or when it was last seen.
fn presence(device: &DeviceInfo, now: u64) -> String {
    if device.this {
        return "This device".into();
    }
    if device.connected {
        return "Online".into();
    }
    match device.last_seen {
        None => "Never seen".into(),
        Some(seen) => match now.saturating_sub(seen) {
            0..60 => "Seen just now".into(),
            age @ 60..3600 => format!("Seen {}m ago", age / 60),
            age @ 3600..86400 => format!("Seen {}h ago", age / 3600),
            86400..172800 => "Seen yesterday".into(),
            age => format!("Seen {}d ago", age / 86400),
        },
    }
}

/// The daemon's message, as a sentence.
fn sentence(message: &str) -> String {
    crate::onboarding::sentence(message)
}

/// A row's padding either side.
const ROW_PX: f32 = 14.0;

/// The page.
pub fn page(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let body = match d.mode {
        Mode::List => list_view(s, k),
        Mode::Add => field_view(s, k, Mode::Add),
        Mode::Create => field_view(s, k, Mode::Create),
        Mode::Vaults => vaults_view(s, k),
        Mode::Join => join_view(s, k),
    };
    col().key("devices").w_full().h_full().min_h(0.0).child(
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
                    .px(40.0 - ROW_PX)
                    .pt(22.0)
                    .pb(32.0)
                    .child(
                        col()
                            .key("devices-col")
                            .w_full()
                            .max_w(PAGE_W)
                            .gap(18.0)
                            .child(body),
                    ),
            ),
    )
}

/// A muted line on the page's text edge.
fn quiet(k: &Kit, key: &str, words: String, ink: Color) -> El {
    text(words)
        .key(key.to_owned())
        .font(k.ty.text_small)
        .color(ink)
        .wrap()
        .w_full()
        .px(ROW_PX)
}

/// The tint under the row the keys are on.
fn tint(k: &Kit) -> Color {
    if k.dark {
        k.light(0.05)
    } else {
        k.dark_a(0.04)
    }
}

/// A row that acts when pressed: lit while the keys are on it.
fn action_row(k: &Kit, key: &str, label: &str, lit: bool, mode: Mode) -> El {
    let plus = (mode == Mode::Add).then(|| {
        rune::icon(&crate::view::theme::PLUS, 16.0)
            .key("icon")
            .color(k.c.icon_muted)
    });
    row()
        .key(key.to_owned())
        .role("button")
        .label(label.to_owned())
        .w_full()
        .h(44.0)
        .px(ROW_PX)
        .gap(8.0)
        .center_y()
        .fill(if lit { tint(k) } else { Color::TRANSPARENT })
        .hover(tint(k))
        .on_press_tx(move |s: &mut App, tx| {
            tx.instant();
            s.nav.keyed = false;
            s.devices_mode(mode, tx);
        })
        .children(plus)
        .child(
            text(label.to_owned())
                .key("label")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong),
        )
}

fn list_view(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let now = crate::activity::now();
    let lit = |at: usize| s.nav.keyed && d.row == at;
    let devices = d.list.iter().map(|device| {
        row()
            .key(format!("device-{}", device.id))
            .role("group")
            .label(device_label(device))
            .w_full()
            .h(44.0)
            .px(ROW_PX)
            .gap(12.0)
            .center_y()
            .child(
                text(device_label(device))
                    .key("name")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_strong)
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .truncate(),
            )
            .child(
                text(presence(device, now))
                    .key("presence")
                    .font(k.ty.text_small)
                    .color(if device.connected || device.this {
                        k.c.text_muted
                    } else {
                        k.c.text_faint
                    }),
            )
    });
    let mut rows: Vec<El> = devices.collect();
    rows.push(action_row(k, "add-device", "Add device", lit(0), Mode::Add));
    col()
        .key("devices-list")
        .w_full()
        .gap(10.0)
        .children(
            d.error
                .clone()
                .map(|e| quiet(k, "devices-error", e, k.c.danger.fg)),
        )
        .children(
            d.done
                .clone()
                .map(|done| quiet(k, "devices-done", done, k.c.text_muted)),
        )
        .child(group(k, "", rows))
        .child(
            row()
                .key("vaults-link")
                .role("button")
                .label("Vaults")
                .h(28.0)
                .px(ROW_PX)
                .radius(6.0)
                .center_y()
                .fill(if lit(1) { tint(k) } else { Color::TRANSPARENT })
                .hover(tint(k))
                .on_press_tx(|s: &mut App, tx| {
                    tx.instant();
                    s.nav.keyed = false;
                    s.devices_mode(Mode::Vaults, tx);
                })
                .child(
                    text("Vaults…")
                        .key("label")
                        .font(k.ty.text_small)
                        .color(k.c.text_muted),
                ),
        )
}

fn vaults_view(s: &App, k: &Kit) -> El {
    let lit = |at: usize| s.nav.keyed && s.devices.row == at;
    col()
        .key("vaults")
        .w_full()
        .gap(10.0)
        .child(group(
            k,
            "",
            vec![
                action_row(k, "join-vault", "Join a vault", lit(0), Mode::Join),
                action_row(k, "create-vault", "Create a vault", lit(1), Mode::Create),
            ],
        ))
        .child(buttons(k, None))
}

/// Cancel, and the flow's own button.
fn buttons(k: &Kit, primary: Option<El>) -> El {
    row()
        .key("buttons")
        .w_full()
        .px(ROW_PX)
        .gap(8.0)
        .child(el().grow(1.0))
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Regular)
                .on_press_tx(|s: &mut App, tx| {
                    tx.instant();
                    s.devices_back(tx);
                })
                .build(k)
                .key("cancel")
                .focusable(false),
        )
        .children(primary)
}

/// Add's code or Create's name, with its button.
fn field_view(s: &App, k: &Kit, mode: Mode) -> El {
    let d = &s.devices;
    let (field, key, placeholder, label, busy_label) = match mode {
        Mode::Add => (
            &d.code,
            "device-code",
            "Code from the new device",
            "Approve",
            "Approving…",
        ),
        _ => (&d.name, "vault-name", "Vault name", "Create", "Creating…"),
    };
    let input = TextInput::new(field)
        .placeholder(placeholder)
        .width(None)
        .height(36.0)
        .disabled(d.busy);
    let input = if mode == Mode::Add {
        input.on_edit(|s: &mut App| &mut s.devices.code)
    } else {
        input.on_edit(|s: &mut App| &mut s.devices.name)
    }
    .on_key(|s: &mut App, ev, tx| s.device_field_key(ev, tx))
    .build(k)
    .key(key)
    .label(placeholder);
    let primary = Button::new(if d.busy { busy_label } else { label })
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Regular)
        .disabled(d.busy || field.text.trim().is_empty())
        .on_press(move |s: &mut App| match mode {
            Mode::Add => s.approve_device(),
            _ => s.create_vault(),
        })
        .build(k)
        .key("submit")
        .focusable(false);
    col()
        .key(if mode == Mode::Add { "add" } else { "create" })
        .w_full()
        .gap(12.0)
        .child(col().key("field").w_full().px(ROW_PX).child(input))
        .children(
            d.problem
                .clone()
                .map(|p| quiet(k, "problem", p, k.c.danger.fg)),
        )
        .child(buttons(k, Some(primary)))
        .children((mode == Mode::Add && s.can_pair_iphone()).then(|| {
            row()
                .key("qr-link")
                .role("button")
                .label("Show a QR code instead")
                .h(28.0)
                .px(ROW_PX)
                .radius(6.0)
                .center_y()
                .hover(tint(k))
                .on_press_tx(|s: &mut App, tx| s.open_pair_iphone(tx))
                .child(
                    text("Show a QR code instead")
                        .key("label")
                        .font(k.ty.text_small)
                        .color(k.c.text_muted),
                )
        }))
}

/// This device's code, big, until a device in the vault approves it.
fn join_view(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let status = match (&d.join_code, &d.joining, &d.problem) {
        (_, _, Some(problem)) => quiet(k, "problem", problem.clone(), k.c.danger.fg),
        (_, Some(vault), _) => waiting(k, format!("Joining {vault}")),
        (Some(_), _, _) => waiting(k, "Waiting for approval".into()),
        _ => waiting(k, "Making a code".into()),
    };
    col()
        .key("join")
        .w_full()
        .gap(14.0)
        .children(d.join_code.as_ref().map(|code| {
            col()
                .key("code-col")
                .w_full()
                .px(ROW_PX)
                .gap(6.0)
                .child(
                    text(code.replace('-', " "))
                        .key("code")
                        .role("status")
                        .font(TextStyle::new(26.0, 500.0).lh(34.0))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("On a device in the vault, enter it under Devices, Add device.")
                        .key("how")
                        .font(FACT.lh(16.0))
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
        }))
        .child(status)
        .child(buttons(k, None))
}

fn waiting(k: &Kit, words: String) -> El {
    row()
        .key("waiting")
        .px(ROW_PX)
        .gap(10.0)
        .center_y()
        .child(crate::onboarding::ceremony::waiting(k))
        .child(
            text(words)
                .key("waiting-words")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(this: bool, connected: bool, last_seen: Option<u64>) -> DeviceInfo {
        DeviceInfo {
            id: "abcdef0123".into(),
            name: None,
            this,
            connected,
            last_seen,
        }
    }

    #[test]
    fn presence_says_where_a_device_is() {
        assert_eq!(presence(&device(true, true, None), 0), "This device");
        assert_eq!(presence(&device(false, true, None), 0), "Online");
        assert_eq!(presence(&device(false, false, None), 0), "Never seen");
        assert_eq!(
            presence(&device(false, false, Some(1_000)), 1_000 + 3 * 3600),
            "Seen 3h ago"
        );
        assert_eq!(
            presence(&device(false, false, Some(1_000)), 1_000 + 30 * 3600),
            "Seen yesterday"
        );
        assert_eq!(device_label(&device(false, false, None)), "abcdef01");
    }
}
