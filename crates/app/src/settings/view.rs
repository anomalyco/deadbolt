//! Settings' page: titled cards of rows under the window's toolbar, which
//! titles the page (`crate::vault::view`) and holds still above a hairline
//! while the cards scroll, over the page's own hint bar. Each card's heading
//! and every row's words start on one line down the page; the cards hang
//! outward from it by the rows' padding.

use deadbolt_proto::daemon::UnlockMethod;
use rune::{Color, El, Span, TextStyle, Transition, col, el, rich, row, spacer, text};
use rune_kit::{Kit, Select, SelectAppearance, Switch};

use super::{Row, picked, picks};
use crate::model::App;
use crate::view::theme::{PAGE_W, card, card_rule};
use crate::view::{LIST_EDGE, device_name, hint, scroll_col};

/// A row's padding either side, and how far the cards hang out from the
/// page's text.
const ROW_PX: f32 = 14.0;
/// Every choice's field, so they share an edge down the page.
const SELECT_W: f32 = 152.0;
/// What a row does, under its label.
const ABOUT: TextStyle = TextStyle::new(12.0, 440.0).lh(16.0);

pub fn page(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let p = Paint {
        s,
        k,
        keyed: s.keyed_row(),
    };
    let shown = super::rows(s);
    let method = s.unlock_method();

    let mut locking = Vec::new();
    if shown.contains(&Row::QuickUnlock) {
        let about = match method {
            UnlockMethod::Passphrase => "Always asks for your passphrase.",
            UnlockMethod::TouchId => "Unlock the vaults with your fingerprint.",
            // The one line here that earns a second: what it gives away.
            UnlockMethod::DeviceSession => {
                "Unlocked whenever this Mac is. Anyone who unlocks this Mac can open Deadbolt."
            }
        };
        let control = choice(s, k, layer, Row::QuickUnlock, "Quick unlock");
        locking.push(p.row(Row::QuickUnlock, "Quick unlock", about, Vec::new(), control));
    }
    if shown.contains(&Row::PassphraseAfter) {
        let about = match (method, s.passphrase_after_secs()) {
            (UnlockMethod::TouchId, None) => "Keep your 24-word recovery kit safe.",
            (UnlockMethod::TouchId, Some(_)) => "So you don't forget it.",
            (UnlockMethod::DeviceSession, None) => "Asks again when this Mac restarts.",
            (UnlockMethod::DeviceSession, Some(_)) => "Or sooner, when this Mac restarts.",
            (UnlockMethod::Passphrase, _) => "",
        };
        let control = choice(s, k, layer, Row::PassphraseAfter, "Ask for passphrase");
        locking.push(p.row(
            Row::PassphraseAfter,
            "Ask for passphrase",
            about,
            Vec::new(),
            control,
        ));
    }
    // The timeout, not a countdown: a "locks in 7h 58m" frozen at the last
    // status would be wrong the minute after it was drawn.
    let control = choice(s, k, layer, Row::AutoLock, "Auto-lock");
    locking.push(p.row(
        Row::AutoLock,
        "Auto-lock",
        "Locks the vaults after this long without activity.",
        Vec::new(),
        control,
    ));
    let with_this_mac = method == UnlockMethod::DeviceSession;
    let sleep = Switch::new(s.lock_on_sleep())
        .label("Lock on sleep")
        .hide_label()
        .disabled(with_this_mac)
        .on_toggle(|s: &mut App| {
            s.press_setting(Row::LockOnSleep);
            s.toggle_lock_on_sleep();
        })
        .build(k)
        .key("lock-on-sleep-switch")
        .focusable(false);
    locking.push(p.row(
        Row::LockOnSleep,
        "Lock on sleep",
        if with_this_mac {
            "Always on while this Mac unlocks the vaults."
        } else {
            "Locks when this Mac sleeps."
        },
        Vec::new(),
        sleep,
    ));
    let screen_lock = Switch::new(s.lock_on_screen_lock())
        .label("Lock on screen lock")
        .hide_label()
        .disabled(with_this_mac)
        .on_toggle(|s: &mut App| {
            s.press_setting(Row::LockOnScreenLock);
            s.toggle_lock_on_screen_lock();
        })
        .build(k)
        .key("lock-on-screen-lock-switch")
        .focusable(false);
    locking.push(p.row(
        Row::LockOnScreenLock,
        "Lock on screen lock",
        if with_this_mac {
            "Always on while this Mac unlocks the vaults."
        } else {
            "Locks when this Mac's screen locks. While off, auto-approve pauses until unlocked."
        },
        Vec::new(),
        screen_lock,
    ));

    let control = choice(s, k, layer, Row::Clear, "Clear copied secrets");
    let clear = p.row(
        Row::Clear,
        "Clear copied secrets",
        "How long a copied secret stays on the clipboard.",
        Vec::new(),
        control,
    );
    let breaches = Switch::new(s.breach_checks_enabled())
        .label("Check for breached passwords")
        .hide_label()
        .disabled(s.health.setting_busy)
        .on_toggle(|s: &mut App| {
            s.press_setting(Row::Breaches);
            s.toggle_breach_checks();
        })
        .build(k)
        .key("breaches-switch")
        .focusable(false);
    let breach_error = s
        .health
        .setting_error
        .as_ref()
        .map(|error| problem(k, "breach-error", error));
    let breaches = p.row(
        Row::Breaches,
        "Check for breached passwords",
        "Only a 5-character hash prefix goes to Have I Been Pwned.",
        breach_error.into_iter().collect(),
        breaches,
    );

    let (problems, recorder) = crate::shortcut::setting(s, k);
    let mut access = vec![p.row(
        Row::Shortcut,
        "Quick panel",
        if s.hotkey.shortcut.is_some() {
            "Search and copy from any app."
        } else {
            "Without a shortcut, the panel opens only from inside Deadbolt."
        },
        problems,
        recorder,
    )];
    if let Some(button) = crate::install::setting(s, k) {
        let installed = s
            .installer
            .as_ref()
            .is_some_and(crate::install::Installer::installed);
        access.push(p.row(
            Row::Command,
            "deadbolt command",
            if installed {
                "Installed. Use your vault from Terminal and scripts."
            } else {
                "Use your vault from Terminal and scripts."
            },
            Vec::new(),
            button,
        ));
    }

    let (show, entries) = crate::activity::setting(s, k);
    let mut activity = vec![p.row(
        Row::Activity,
        "Recent activity",
        "What apps and commands asked your vaults for.",
        Vec::new(),
        show,
    )];
    activity.extend(entries);

    let body = col()
        .key("settings-col")
        .w_full()
        .max_w(PAGE_W)
        .gap(22.0)
        .children(update(s, k).map(|row| group(k, "Updates", vec![row])))
        .child(group(k, "Locking", locking))
        .child(group(k, "Privacy", vec![clear, breaches]))
        .child(group(k, "Quick access", access))
        .children(devices(s, k, &p, &shown).map(|rows| group(k, "Devices", rows)))
        .child(group(k, "Activity", activity));
    col()
        .key("settings")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(
            el().key("toolbar-rule")
                .h(1.0)
                .w_full()
                .fill(k.c.border_weak),
        )
        .child(
            scroll_col("settings-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll_margin(LIST_EDGE)
                .child(
                    col()
                        .key("settings-page")
                        .w_full()
                        .items_center()
                        .px(40.0 - ROW_PX)
                        .pt(20.0)
                        .pb(32.0)
                        .child(body),
                ),
        )
        .child(foot(s, k))
}

/// What every row is drawn with.
struct Paint<'a> {
    s: &'a App,
    k: &'a Kit,
    /// The row the keys are on, while the page shows it.
    keyed: Option<Row>,
}

impl Paint<'_> {
    /// A row: its label over what it does, the control at its end. A press
    /// anywhere on it puts the keys there; only the keys draw where they are,
    /// as a tint the control sits on rather than in.
    fn row(&self, r: Row, label: &str, about: &str, problems: Vec<El>, control: El) -> El {
        let k = self.k;
        // A row's own failure sits under what the setting does, which stays.
        let failed = self
            .s
            .settings_error
            .as_ref()
            .filter(|(key, _)| *key == r.key())
            .map(|(_, message)| problem(k, "setting-error", message));
        let tint = if k.dark {
            k.light(0.05)
        } else {
            k.dark_a(0.04)
        };
        row()
            .key(format!("set-{}", r.key()))
            .role("group")
            .label(label.to_owned())
            .w_full()
            .min_h(52.0)
            .px(ROW_PX)
            .py(10.0)
            .gap(16.0)
            .center_y()
            .fill(if self.keyed == Some(r) {
                tint
            } else {
                Color::TRANSPARENT
            })
            .on_press_tx(move |s: &mut App, tx| {
                tx.instant();
                s.press_setting(r);
            })
            .child(words(k, label, about).children(failed).children(problems))
            .child(control)
    }
}

/// A row's label over what it does. The column has a width to wrap inside
/// before it grows, so a second line is counted in the row's height.
fn words(k: &Kit, label: &str, about: &str) -> El {
    col()
        .key("words")
        .w(120.0)
        .min_w(120.0)
        .grow(1.0)
        .gap(2.0)
        .child(
            text(label.to_owned())
                .key("label")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong),
        )
        .children((!about.is_empty()).then(|| about_line(k, about)))
}

/// A row's line under its label. Commands marked with backticks
/// (`deadbolt join`) read as code: monospace, a touch smaller so they sit
/// on the line's x-height, on the keycaps' faint fill, each kept on one line
/// where the words around it wrap.
fn about_line(k: &Kit, about: &str) -> El {
    let line = if about.contains('`') {
        let (words, commands) = code_ranges(about);
        let spans = commands
            .iter()
            .map(|c| {
                Span::new(c.start, c.end)
                    .mono()
                    .size(11.5)
                    .color(k.c.text_base)
                    .bg(crate::view::keycap::fill(k), 2.0)
            })
            .collect();
        rich(words, spans).no_wrap_ranges(commands)
    } else {
        text(about.to_owned()).wrap()
    };
    line.key("about").font(ABOUT).color(k.c.text_muted).w_full()
}

/// `about` without the backticks around its commands, and where each
/// command is in what's left. A backtick without a partner stays as written.
fn code_ranges(about: &str) -> (String, Vec<std::ops::Range<usize>>) {
    let mut words = String::with_capacity(about.len());
    let mut commands = Vec::new();
    let mut rest = about;
    while let Some((before, after)) = rest.split_once('`')
        && let Some((command, tail)) = after.split_once('`')
    {
        words.push_str(before);
        if !command.is_empty() {
            commands.push(words.len()..words.len() + command.len());
        }
        words.push_str(command);
        rest = tail;
    }
    words.push_str(rest);
    (words, commands)
}

fn problem(k: &Kit, key: &str, words: &str) -> El {
    text(words.to_owned())
        .key(key.to_owned())
        .role("alert")
        .font(k.ty.small_medium)
        .color(k.c.danger.fg)
        .wrap()
        .w_full()
        .transition(Transition::opacity())
}

/// A choice row's control: the value in a field, and its options in a menu
/// under it. The field never takes the keys' focus (the row has them); the
/// open menu does, until a choice or Esc closes it. The menu stays inside
/// the page's scroll, clear of the hint bar under it, and the wheel over the
/// page closes it as the page moves, so it never floats away from its field.
fn choice(s: &App, k: &Kit, layer: &mut Vec<El>, r: Row, label: &str) -> El {
    let method = s.unlock_method();
    let options: Vec<String> = picks(s, r).into_iter().map(|p| p.words(method)).collect();
    let current = picked(s, r).map(|p| p.words(method));
    let from = layer.len();
    let field = Select::new(r.key(), &options)
        .appearance(SelectAppearance::Field)
        .width(SELECT_W)
        .menu_width(SELECT_W)
        .current(current.as_deref())
        .label(label)
        .open(s.open_menu() == Some(r))
        .modal_wheel_outside(true)
        .on_toggle(move |s: &mut App| s.toggle_menu(r))
        // A press that closes it leaves no row lit, as any press does.
        .on_close_tx(|s: &mut App, tx| {
            s.nav.menu = None;
            if !tx.by_keys() {
                s.nav.keyed = false;
            }
        })
        .on_choose(move |s: &mut App, chosen, tx| s.pick(r, chosen, tx.by_keys()))
        .build(k, layer)
        .focusable(false);
    let menu = layer.split_off(from);
    layer.extend(
        menu.into_iter()
            .map(|item| item.anchored_in("settings-scroll")),
    );
    field
}

/// A titled card: its heading on the page's text line, its rows parted by
/// hairlines that stop short of the card's edges.
fn group(k: &Kit, title: &str, rows: Vec<El>) -> El {
    let mut surface = card(k, "card").clip_rounded(crate::view::theme::CARD_RADIUS);
    for (i, r) in rows.into_iter().enumerate() {
        if i > 0 {
            surface = surface.child(
                row()
                    .key(format!("rule{i}"))
                    .w_full()
                    .px(ROW_PX)
                    .child(el().h(1.0).grow(1.0).fill(card_rule(k))),
            );
        }
        surface = surface.child(r);
    }
    col()
        .key(format!("group-{}", title.to_lowercase().replace(' ', "-")))
        .role("group")
        .label(title.to_owned())
        .w_full()
        .gap(7.0)
        .child(
            text(title.to_owned())
                .key("heading")
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .px(ROW_PX)
                .a11y_hidden(),
        )
        .child(surface)
}

/// This device, how many others share the vault, and the **Pair iPhone** sheet trigger.
fn devices(s: &App, k: &Kit, p: &Paint<'_>, shown: &[Row]) -> Option<Vec<El>> {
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
    if shown.contains(&Row::PairIphone) {
        let pair_btn = crate::settings::button("Pair iPhone")
            .on_press_tx(|s: &mut App, tx| {
                s.press_setting(Row::PairIphone);
                s.open_pair_iphone(tx);
            })
            .build(k)
            .key("pair-iphone-button")
            .focusable(false);
        rows.push(p.row(
            Row::PairIphone,
            "Pair iPhone",
            "Add your vaults to Deadbolt on iPhone with a single QR scan.",
            Vec::new(),
            pair_btn,
        ));
    }
    (!rows.is_empty()).then_some(rows)
}

/// A newer Deadbolt the daemon's background check found, quietly: nothing
/// installs until deadbolt update runs.
fn update(s: &App, k: &Kit) -> Option<El> {
    let update = s.status.as_ref()?.update.as_ref()?;
    let label = format!("Deadbolt {} is available", update.version);
    Some(info(
        k,
        "update",
        &label,
        "Run `deadbolt update` in Terminal to install it.",
    ))
}

/// An information row: a label over its line, and no control.
fn info(k: &Kit, key: &str, label: &str, detail: &str) -> El {
    row()
        .key(format!("info-{key}"))
        .role("group")
        .label(label.to_owned())
        .w_full()
        .min_h(52.0)
        .px(ROW_PX)
        .py(10.0)
        .center_y()
        .child(words(k, label, detail))
}

/// The page's keys along its foot, as the vault's pages say theirs: what the
/// row the keys are on takes, and nothing it doesn't.
fn foot(s: &App, k: &Kit) -> El {
    let mut keys = Vec::new();
    if s.hotkey.recorder.is_recording() {
        keys.push(hint(k, "h-back", &["esc"], "Cancel"));
        keys.push(hint(k, "h-clear", &["⌫"], "No shortcut"));
    } else if s.open_menu().is_some() {
        keys.push(hint(k, "h-move", &["↑", "↓"], "Move"));
        keys.push(hint(k, "h-change", &["⏎"], "Choose"));
        keys.push(hint(k, "h-back", &["esc"], "Close"));
    } else {
        keys.push(hint(k, "h-move", &["↑", "↓"], "Move"));
        if let Some(r) = s.keyed_row() {
            let does = match r {
                r if r.is_choice() => Some("Choose"),
                Row::LockOnSleep | Row::LockOnScreenLock
                    if s.unlock_method() == UnlockMethod::DeviceSession =>
                {
                    None
                }
                Row::LockOnSleep => Some(turn(s.lock_on_sleep())),
                Row::LockOnScreenLock => Some(turn(s.lock_on_screen_lock())),
                // Its switch is off limits while a change is on its way.
                Row::Breaches if s.health.setting_busy => None,
                Row::Breaches => Some(turn(s.breach_checks_enabled())),
                Row::Shortcut => Some("Record"),
                Row::Command => Some("Open"),
                Row::PairIphone => Some("Pair"),
                Row::Activity if s.activity.open => Some("Hide"),
                Row::Activity => Some("Show"),
                _ => None,
            };
            keys.extend(does.map(|does| hint(k, "h-change", &["⏎"], does)));
            if r.is_choice() {
                keys.push(hint(k, "h-adjust", &["←", "→"], "Adjust"));
            }
            if r == Row::Shortcut {
                let (try_again, reset) = s.shortcut_actions();
                keys.extend(try_again.then(|| hint(k, "h-retry", &["T"], "Try again")));
                keys.extend(reset.then(|| hint(k, "h-reset", &["R"], "Reset")));
            }
        }
        keys.push(hint(k, "h-back", &["esc"], "Back"));
    }
    row()
        .key("settings-hints")
        .w_full()
        .h(36.0)
        .px(20.0)
        .gap(16.0)
        .center_y()
        .child(
            row()
                .key("h-keys")
                .shrink()
                .min_w(0.0)
                .pr(16.0)
                .gap(16.0)
                .center_y()
                .clip_fade(0.0, 0.0, 16.0, 0.0)
                .children(keys),
        )
        .child(spacer())
        .child(
            row()
                .key("h-help")
                .label("Shortcuts")
                .child(crate::view::keycap::keys(k, &["?"])),
        )
}

/// What ↵ does to a switch that is `on`.
fn turn(on: bool) -> &'static str {
    if on { "Turn off" } else { "Turn on" }
}

#[cfg(test)]
mod tests {
    use super::code_ranges;

    #[test]
    fn backticks_mark_commands_and_a_lone_one_stays() {
        let (words, commands) = code_ranges("Run `deadbolt join`, then `deadbolt approve`.");
        assert_eq!(words, "Run deadbolt join, then deadbolt approve.");
        let marked: Vec<&str> = commands.iter().map(|c| &words[c.clone()]).collect();
        assert_eq!(marked, ["deadbolt join", "deadbolt approve"]);

        let (words, commands) = code_ranges("Run `deadbolt update` or it`s stale");
        assert_eq!(words, "Run deadbolt update or it`s stale");
        assert_eq!(commands.len(), 1);
        assert_eq!(&words[commands[0].clone()], "deadbolt update");

        let (words, commands) = code_ranges("No commands, just a ` here");
        assert_eq!(words, "No commands, just a ` here");
        assert!(commands.is_empty());
        assert_eq!(code_ranges("Empty `` pair").0, "Empty  pair");
    }
}
