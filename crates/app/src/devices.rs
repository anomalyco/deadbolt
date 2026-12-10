//! Devices, a section of the rail: the vault's devices, each online or how
//! long since it was seen, and Add device. Adding goes one way: this device
//! shows a code (and a QR code for a phone) and waits; the new device enters
//! it, and that is the whole approval. The sheet says who joined, with a
//! quiet Remove, and closes itself. Join a vault and New vault (from the
//! vault switcher) are the other two sheets: a code to enter, or a name.

mod sheet;
pub mod worker;

pub(crate) use sheet::{scrim, sheet, surface};

use deadbolt_client::Paths;
use deadbolt_proto::daemon::{Command, DeviceInfo, Reply};
use rune::{Color, El, Icon, Key, KeyEvent, TextEdit, TextStyle, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use zeroize::Zeroizing;

use crate::daemon::{Done, Failure, Job};
use crate::model::{App, Screen, VaultPane};
use crate::onboarding::worker::{Progress, Worker as VaultWorker};
use crate::view::qr::QrMatrix;
use crate::view::theme::{DESKTOP, DEVICE_BROWSER, LAPTOP, PAGE_W, PHONE, PLUS};
use crate::view::{LIST_EDGE, scroll_col};

/// The sheet over the window, if any.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    List,
    /// This device's code and QR code, waiting for a device to use one.
    Add,
    /// A code from another device's Add device, to join its vault.
    Join,
    /// A new vault's name.
    Create,
    /// Confirming `Devices::removing` is to be taken out of the vault.
    Remove,
}

/// How long a code works, as the daemon gives it.
pub(super) const CODE_SECS: f64 = 300.0;
/// How long "<name> joined" stays before the sheet closes itself.
const JOINED_FOR: f64 = 3.0;
/// How long "Joined" stays on the device that joined.
const NOTED_FOR: f64 = 1.6;

pub struct Devices {
    /// The vault's devices, this one first.
    pub list: Vec<DeviceInfo>,
    pub loaded: bool,
    pub error: Option<String>,
    pub mode: Mode,
    /// Add: the code and when it stops working (Unix seconds).
    pub code: Option<(Zeroizing<String>, u64)>,
    /// Add: the phone's QR invite.
    pub qr: Option<QrMatrix>,
    /// Add: the device that joined, and when on the app's clock.
    pub joined: Option<(DeviceInfo, f64)>,
    /// Join: the code typed. Create: the vault's name.
    pub field: TextEdit,
    /// Joining or creating is under way.
    pub busy: bool,
    /// Why the last one failed.
    pub problem: Option<String>,
    /// Join finished: "Joined" shows until then (the app's clock).
    pub noted: Option<f64>,
    /// The row the keys are on.
    pub row: Option<usize>,
    /// Remove: the device to take out.
    pub removing: Option<DeviceInfo>,
    pub adder: worker::Worker,
    pub vaults: VaultWorker,
    list_seq: u64,
    seq: u64,
}

impl Default for Devices {
    fn default() -> Self {
        Devices {
            list: Vec::new(),
            loaded: false,
            error: None,
            mode: Mode::List,
            code: None,
            qr: None,
            joined: None,
            field: TextEdit::new(""),
            busy: false,
            problem: None,
            noted: None,
            row: None,
            removing: None,
            adder: worker::Worker::offline(),
            vaults: VaultWorker::offline(),
            list_seq: 0,
            seq: 0,
        }
    }
}

impl Devices {
    /// Closes the sheet, hanging up whatever was under way: a code stops
    /// working.
    pub(crate) fn close(&mut self) {
        self.adder.cancel();
        self.vaults.cancel();
        self.seq += 1;
        self.mode = Mode::List;
        self.code = None;
        self.qr = None;
        self.joined = None;
        self.field = TextEdit::new("");
        self.busy = false;
        self.problem = None;
        self.noted = None;
        self.removing = None;
    }

    /// Forgets the list too: the vault locked.
    pub(crate) fn forget(&mut self) {
        self.close();
        self.row = None;
        self.list.clear();
        self.loaded = false;
        self.error = None;
    }

    /// The window is closing.
    pub(crate) fn stop(&mut self) {
        self.adder.stop();
        self.vaults.stop();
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
                let d = &mut self.devices;
                d.row = d.row.filter(|&row| row < list.len());
                self.devices.list = list;
                self.devices.loaded = true;
                self.devices.error = None;
            }
            Err(failure) if failure.locked() => self.on_locked(tx),
            Err(failure) => self.devices.error = Some(failure.message),
        }
    }

    /// Opens `mode`'s sheet: Add starts the code, Join and Create focus
    /// their field.
    pub fn devices_mode(&mut self, mode: Mode, tx: &mut Tx) {
        if self.screen != Screen::Vault || self.panel.is_some() {
            return;
        }
        let d = &mut self.devices;
        d.close();
        d.mode = mode;
        match mode {
            Mode::Add => self.issue_code(),
            Mode::Join | Mode::Create => {
                self.devices.field.focused = true;
                tx.focus("sheet-field", false);
            }
            Mode::Remove | Mode::List => {}
        }
    }

    /// A new code for the sheet: the first, or the next once one expired.
    fn issue_code(&mut self) {
        let vault = self.current_vault().map(|v| v.id.clone());
        let d = &mut self.devices;
        d.seq += 1;
        d.code = None;
        d.qr = None;
        d.adder.add(d.seq, vault);
    }

    /// Closes the sheet.
    pub fn close_devices_sheet(&mut self, tx: &mut Tx) {
        tx.instant();
        tx.blur();
        self.devices.close();
    }

    /// Joins the vault of the device showing the typed code.
    pub fn join_vault(&mut self) {
        let d = &mut self.devices;
        let code = d.field.text.trim().to_owned();
        if d.busy || d.mode != Mode::Join || !code_ready(&code) {
            return;
        }
        d.busy = true;
        d.problem = None;
        d.seq += 1;
        d.vaults.join(d.seq, None, code);
    }

    /// Creates a vault by the typed name.
    pub fn create_vault(&mut self) {
        let d = &mut self.devices;
        let name = d.field.text.trim().to_owned();
        if d.busy || d.mode != Mode::Create || name.is_empty() {
            return;
        }
        d.busy = true;
        d.problem = None;
        d.seq += 1;
        d.vaults.create(d.seq, None, name);
    }

    /// Takes the device that just joined out again.
    fn remove_joined(&mut self, tx: &mut Tx) {
        if let Some((device, _)) = self.devices.joined.take() {
            self.daemon.send(Job::RemoveDevice { device: device.id });
        }
        self.close_devices_sheet(tx);
    }

    /// Asks whether to take `device` (an id in the list) out of the vault.
    /// Never this device: it leaves a vault another way.
    pub fn confirm_remove(&mut self, device: &str, tx: &mut Tx) {
        let Some(found) = self.devices.list.iter().find(|d| d.id == device && !d.this) else {
            return;
        };
        let found = found.clone();
        self.devices_mode(Mode::Remove, tx);
        self.devices.removing = Some(found);
    }

    /// Takes the device being confirmed out of the vault.
    pub fn remove_device(&mut self) {
        let d = &mut self.devices;
        if d.busy || d.mode != Mode::Remove {
            return;
        }
        let Some(device) = &d.removing else {
            return;
        };
        d.busy = true;
        d.problem = None;
        self.daemon.send(Job::RemoveDevice {
            device: device.id.clone(),
        });
    }

    pub(crate) fn on_device_removed(&mut self, result: Result<(), Failure>, tx: &mut Tx) {
        let confirming = self.devices.mode == Mode::Remove;
        match result {
            Ok(()) => {
                if confirming {
                    self.close_devices_sheet(tx);
                }
                self.load_devices();
            }
            Err(failure) if failure.locked() => self.on_locked(tx),
            Err(failure) if confirming => {
                self.devices.busy = false;
                self.devices.problem = Some(sentence(&failure.message));
            }
            Err(failure) => self.devices.error = Some(sentence(&failure.message)),
        }
    }

    /// Applies the add's and the vault requests' progress, and closes a
    /// finished sheet once it has shown its news.
    pub(crate) fn poll_devices(&mut self, now: f64, tx: &mut Tx) -> bool {
        let mut changed = false;
        for progress in self.devices.adder.drain() {
            changed |= self.on_add_progress(progress, now, tx);
        }
        let (progress, _) = self.devices.vaults.drain(now);
        for (seq, p) in progress {
            if seq.is_some_and(|seq| seq != self.devices.seq) {
                continue;
            }
            changed = true;
            self.on_vault_progress(p, now, tx);
        }
        let d = &mut self.devices;
        let until = match (&d.joined, d.noted) {
            (Some((_, at)), _) => Some(at + JOINED_FOR),
            (None, Some(at)) => Some(at + NOTED_FOR),
            _ => None,
        };
        if let Some(until) = until {
            if now >= until {
                d.close();
                changed = true;
            } else {
                tx.wake_after(std::time::Duration::from_secs_f64(until - now));
            }
        } else if d.mode == Mode::Add && d.code.is_some() {
            // The countdown's ring and head move a few times a second.
            tx.wake_after(std::time::Duration::from_millis(250));
        }
        if changed {
            tx.animated();
        }
        changed
    }

    fn on_add_progress(&mut self, progress: worker::Progress, now: f64, tx: &mut Tx) -> bool {
        let d = &mut self.devices;
        match progress {
            worker::Progress::Code {
                seq,
                code,
                expires_unix,
            } if seq == d.seq => {
                d.code = Some((code, expires_unix));
            }
            worker::Progress::Qr { seq, uri } if seq == d.seq => {
                d.qr = QrMatrix::encode(&uri).ok();
            }
            worker::Progress::Added { seq, result } if seq == d.seq && d.mode == Mode::Add => {
                match result {
                    Ok(device) => {
                        d.code = None;
                        d.qr = None;
                        d.joined = Some((device, now));
                        self.load_devices();
                    }
                    Err(failure) if failure.locked() => self.on_locked(tx),
                    // A code that ran out is followed by the next, ring full again.
                    Err(failure) if failure.message.contains("expired") => self.issue_code(),
                    Err(failure) => d.problem = Some(sentence(&failure.message)),
                }
            }
            _ => return false,
        }
        true
    }

    fn on_vault_progress(&mut self, progress: Progress, now: f64, tx: &mut Tx) {
        let d = &mut self.devices;
        match progress {
            Progress::Joined(result) if d.mode == Mode::Join => match result {
                Ok(vault) => {
                    d.busy = false;
                    d.noted = Some(now);
                    self.remember_vault(vault.id);
                    self.daemon.send(Job::Status);
                    self.refresh();
                    self.on_devices_changed();
                }
                Err(failure) if failure.locked() => self.on_locked(tx),
                Err(failure) => {
                    d.busy = false;
                    d.problem = Some(sentence(&failure.message));
                }
            },
            Progress::Created(result) if d.mode == Mode::Create => match result {
                Ok(created) => {
                    d.close();
                    self.remember_vault(created.vault.id.clone());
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

    /// The page's keys: ↑↓ move along the devices, ⌫ or ↵ on one asks to
    /// remove it, ↵ or Space with none adds a device, Esc lets go of the row,
    /// the rest as any page's.
    pub(crate) fn devices_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        let plain = crate::keys::plain(ev);
        let d = &mut self.devices;
        if let Some(step) = crate::keys::step(ev, true) {
            let last = d.list.len().saturating_sub(1);
            d.row = (!d.list.is_empty()).then(|| match d.row {
                None if step < 0 => last,
                None => 0,
                Some(row) => row.saturating_add_signed(step).min(last),
            });
            return true;
        }
        let selected = d.row.and_then(|row| d.list.get(row)).map(|d| d.id.clone());
        match (&ev.key, selected) {
            (Key::Backspace | Key::Delete | Key::Enter, Some(id)) if plain => {
                self.confirm_remove(&id, tx);
                true
            }
            (Key::Escape, Some(_)) if plain => {
                self.devices.row = None;
                true
            }
            (Key::Enter, None) if plain => {
                self.devices_mode(Mode::Add, tx);
                true
            }
            (Key::Text(t), None) if plain && t == " " => {
                self.devices_mode(Mode::Add, tx);
                true
            }
            _ => self.page_key(ev, tx),
        }
    }

    /// The keys while a sheet is open, before anything behind it: Esc
    /// closes it, ↵ submits Join and Create, and typing goes to their field.
    /// `None` when no sheet is open.
    pub(crate) fn devices_sheet_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> Option<bool> {
        let mode = self.devices.mode;
        if mode == Mode::List {
            return None;
        }
        let plain = crate::keys::plain(ev);
        match &ev.key {
            Key::Escape if plain => self.close_devices_sheet(tx),
            Key::Enter if plain && mode == Mode::Join => self.join_vault(),
            Key::Enter if plain && mode == Mode::Create => self.create_vault(),
            Key::Enter if plain && mode == Mode::Remove => self.remove_device(),
            // Locking still locks, and closing still closes.
            _ if crate::keys::chord(ev, 'l') || crate::keys::chord(ev, 'w') => return None,
            Key::Text(t)
                if matches!(mode, Mode::Join | Mode::Create)
                    && !self.devices.field.focused
                    && !ev.mods.cmd
                    && !ev.mods.ctrl
                    && !ev.mods.alt =>
            {
                let field = &mut self.devices.field;
                field.focused = true;
                field.set_caret(field.text.len());
                field.insert(t);
                tx.focus("sheet-field", false);
            }
            _ => {}
        }
        Some(true)
    }
}

/// Whether `code` has a code's four words.
pub(super) fn code_ready(code: &str) -> bool {
    code.split(|c: char| c == '-' || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .count()
        == crate::onboarding::CODE_WORDS
}

pub(crate) async fn list(paths: &Paths, vault: Option<String>, seq: u64) -> Done {
    let result = crate::daemon::call(paths, Command::Devices { vault }, |r| match r {
        Reply::Devices { devices } => Some(devices),
        _ => None,
    })
    .await;
    Done::Devices { seq, result }
}

pub(crate) async fn remove(paths: &Paths, vault: Option<String>, device: String) -> Done {
    let command = Command::DeviceRemove { vault, device };
    let result = crate::daemon::call(paths, command, |r| match r {
        Reply::Device { .. } => Some(()),
        _ => None,
    })
    .await;
    Done::DeviceRemoved { result }
}

/// A device's name, else the start of its id.
pub(super) fn device_label(device: &DeviceInfo) -> String {
    device
        .name
        .clone()
        .unwrap_or_else(|| device.id.chars().take(8).collect())
}

/// What kind of device the name suggests: a phone, a browser, or a computer.
pub(super) fn device_glyph(device: &DeviceInfo) -> &'static Icon {
    let name = device_label(device).to_lowercase();
    let phone = ["iphone", "ipad", "android", "phone", "pixel", "galaxy"];
    let browser = [
        "chrome", "brave", "arc", "edge", "chromium", "helium", "browser",
    ];
    if phone.iter().any(|p| name.contains(p)) {
        &PHONE
    } else if browser.iter().any(|b| name.contains(b)) {
        &DEVICE_BROWSER
    } else if name.contains("mini") || name.contains("studio") || name.contains("desktop") {
        &DESKTOP
    } else {
        &LAPTOP
    }
}

/// How long since a device was seen: "3h", "37d"; nothing for one online.
fn seen(device: &DeviceInfo, now: u64) -> Option<String> {
    if device.this || device.connected {
        return None;
    }
    let Some(seen) = device.last_seen else {
        return Some("never".into());
    };
    Some(match now.saturating_sub(seen) {
        0..60 => "now".into(),
        age @ 60..3600 => format!("{}m", age / 60),
        age @ 3600..86400 => format!("{}h", age / 3600),
        age => format!("{}d", age / 86400),
    })
}

/// An opaque sRGB grey, `v` of 255.
pub(super) fn gray(v: u8) -> Color {
    srgb(&format!("#{v:02x}{v:02x}{v:02x}"))
}

/// An sRGB `#rrggbb`, as Rune's linear colour.
pub(super) fn srgb(hex: &str) -> Color {
    rune::color::hex(hex).unwrap_or(Color::WHITE)
}

/// The online dot's and the joined badge's green.
pub(super) fn green() -> Color {
    srgb("#30d158")
}

/// The daemon's message, as a sentence.
fn sentence(message: &str) -> String {
    crate::onboarding::sentence(message)
}

/// The page: its title and Add device, then the devices.
pub fn page(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let now = crate::activity::now();
    let add = Button::new("Add device")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .icon(&PLUS)
        .on_press_tx(|s: &mut App, tx| s.devices_mode(Mode::Add, tx))
        .build(k)
        .key("add-device")
        .focusable(false);
    let head = row()
        .key("head")
        .w_full()
        .h(28.0)
        .pl(4.0)
        .center_y()
        .child(
            text("Devices")
                .key("title")
                .font(TextStyle::new(15.0, 600.0).lh(20.0))
                .color(k.c.text_strong)
                .grow(1.0),
        )
        .child(add);
    let mut rows = col()
        .key("devices-list")
        .w_full()
        .padding(4.0)
        .radius(11.0)
        .continuous_corners()
        .fill(if k.dark { k.c.layer_01 } else { k.c.layer_02 });
    for (at, device) in d.list.iter().enumerate() {
        rows = rows.child(device_row(k, device, at > 0, d.row == Some(at), now));
    }
    let body = col()
        .key("devices-col")
        .w_full()
        .max_w(PAGE_W)
        .gap(14.0)
        .child(head)
        .children(d.error.clone().map(|e| {
            text(e)
                .key("devices-error")
                .font(k.ty.text_small)
                .color(k.c.danger.fg)
                .wrap()
                .w_full()
                .px(4.0)
        }))
        .children((!d.list.is_empty()).then_some(rows));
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
                    .px(40.0)
                    .pt(22.0)
                    .pb(32.0)
                    .child(body),
            ),
    )
}

/// A device's tile: its kind's glyph, with a dot while it's online.
fn tile(k: &Kit, glyph: &'static Icon, online: bool, ring: Color, size: f32) -> El {
    let ink = if online {
        k.c.icon_base
    } else {
        k.c.icon_faint
    };
    let badge = online.then(|| {
        el().key("online")
            .size(11.0, 11.0)
            .radius(5.5)
            .fill(green())
            .border(2.5, ring)
            .pin(None, Some(-3.0), Some(-3.0), None)
    });
    el().key("tile")
        .size(size, size)
        .radius(8.0)
        .continuous_corners()
        .fill(if k.dark {
            k.light(0.07)
        } else {
            k.dark_a(0.05)
        })
        .center()
        .child(icon(glyph, 19.0).key("glyph").color(ink))
        .children(badge)
}

/// A device: its tile, name and when last seen. Any but this one shows a
/// quiet Remove… where the time was, while hovered or the keys are on it.
fn device_row(k: &Kit, device: &DeviceInfo, rule: bool, selected: bool, now: u64) -> El {
    let online = device.this || device.connected;
    let group = if k.dark { k.c.layer_01 } else { k.c.layer_02 };
    let tag = device.this.then(|| {
        text("This device")
            .key("tag")
            .font(TextStyle::new(11.0, 500.0).lh(14.0))
            .color(k.c.text_muted)
            .px(6.0)
            .py(2.0)
            .radius(5.0)
            .fill(if k.dark {
                k.light(0.065)
            } else {
                k.dark_a(0.05)
            })
    });
    let removable = !device.this;
    let id = device.id.clone();
    let remove = removable.then(|| {
        row()
            .key(format!("remove-{}", device.id))
            .role("button")
            .label(format!("Remove {}…", device_label(device)))
            .h(28.0)
            .px(8.0)
            .radius(6.0)
            .center()
            .hover(if k.dark {
                k.light(0.06)
            } else {
                k.dark_a(0.05)
            })
            .pin(None, Some(12.0), Some(8.0), None)
            .group_opacity(if selected { 1.0 } else { 0.0 }, 1.0)
            .on_press_tx(move |s: &mut App, tx| s.confirm_remove(&id, tx))
            .child(
                text("Remove…")
                    .font(TextStyle::new(12.5, 400.0).lh(16.0))
                    .color(k.c.text_muted),
            )
    });
    let fill = if selected {
        if k.dark {
            k.light(0.05)
        } else {
            k.dark_a(0.04)
        }
    } else {
        Color::TRANSPARENT
    };
    let r = row()
        .key(format!("device-{}", device.id))
        .role("group")
        .label(device_label(device))
        .w_full()
        .h(52.0)
        .radius(8.0)
        .fill(fill)
        .hover_group_pointer()
        .hover_motion(rune::Anim::INSTANT, rune::Anim::INSTANT)
        .pl(10.0)
        .pr(14.0)
        .gap(12.0)
        .center_y()
        .child(tile(k, device_glyph(device), online, group, 32.0))
        .child(
            text(device_label(device))
                .key("name")
                .font(k.ty.ui_medium)
                .color(if online {
                    k.c.text_strong
                } else {
                    k.c.text_muted
                })
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
        .children(tag)
        .child(el().key("gap").grow(1.0))
        .children(seen(device, now).map(|seen| {
            let rest = if removable && selected { 0.0 } else { 1.0 };
            text(seen)
                .key("seen")
                .font(crate::view::tnum(k.ty.small))
                .color(k.c.text_faint)
                .group_opacity(rest, if removable { 0.0 } else { 1.0 })
        }))
        .children(remove);
    if !rule {
        return r;
    }
    col()
        .key(format!("device-row-{}", device.id))
        .w_full()
        .child(
            row()
                .key("rule")
                .w_full()
                .pl(54.0)
                .pr(14.0)
                .child(el().h(1.0).grow(1.0).fill(crate::view::theme::card_rule(k))),
        )
        .child(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, this: bool, connected: bool, last_seen: Option<u64>) -> DeviceInfo {
        DeviceInfo {
            id: "abcdef0123".into(),
            name: Some(name.into()),
            this,
            connected,
            last_seen,
        }
    }

    #[test]
    fn seen_says_how_long_since_and_nothing_for_one_online() {
        assert_eq!(seen(&device("a", true, false, None), 0), None);
        assert_eq!(seen(&device("a", false, true, None), 0), None);
        assert_eq!(
            seen(&device("a", false, false, None), 0).as_deref(),
            Some("never")
        );
        assert_eq!(
            seen(&device("a", false, false, Some(1_000)), 1_000 + 37 * 86400).as_deref(),
            Some("37d")
        );
    }

    #[test]
    fn a_name_suggests_the_kind_of_device() {
        assert_eq!(
            device_glyph(&device("Dax’s iPhone", false, false, None)).name,
            "device-phone"
        );
        assert_eq!(
            device_glyph(&device("Chrome", false, false, None)).name,
            "device-browser"
        );
        assert_eq!(
            device_glyph(&device("apollo", false, false, None)).name,
            "device-laptop"
        );
    }

    #[test]
    fn a_code_is_ready_at_four_words() {
        assert!(code_ready("violin garden tiger lamp"));
        assert!(code_ready("violin-garden-tiger-lamp"));
        assert!(!code_ready("violin garden tiger"));
    }
}
