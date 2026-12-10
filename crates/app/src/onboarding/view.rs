//! Drawing first run: the welcome, the join's code, the passphrase form,
//! notices as one calm line, and the empty-vault guide; `ceremony` draws progress, the pairing code, and the
//! moment the vault is ready.
//!
//! Motion: steps swap with the app's whole-state replacement, except progress
//! and its result, which share one panel so the bolt can throw. Hints swap in
//! place under their fields. Reduced motion drops the travel and keeps the
//! fades (Rune's runtime).

use rune::{
    Cursor, Edge, El, Icon, ScrollSpec, Spring, TextEdit, TextStyle, Transition, Tx, col, el, icon,
    row, text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, SegmentedControl, TextInput};

use super::{Flow, Source, Step, Strength};
use crate::model::App;
use crate::view::{INFO, Notice, Paged, Severity, reveal_button};

pub(crate) const PANEL_W: f32 = 400.0;
/// A nudge's width: `rune_kit::Toast`'s.
const TOAST_W: f32 = 320.0;

pub static CHEVRON_LEFT: Icon = Icon {
    name: "deadbolt-chevron-left",
    view: 16.0,
    body: r#"<path d="M10 3.5L5.5 8l4.5 4.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
pub static CHEVRON_RIGHT: Icon = Icon {
    name: "deadbolt-chevron-right",
    view: 16.0,
    body: r#"<path d="M6 3.5L10.5 8 6 12.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
pub static PLUS: Icon = Icon {
    name: "deadbolt-plus",
    view: 16.0,
    body: r#"<path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
pub static DEVICES: Icon = Icon {
    name: "deadbolt-devices",
    view: 16.0,
    body: r#"<rect x="1.75" y="3" width="9" height="6.5" rx="1" stroke="currentColor" stroke-width="1.25"/><path d="M4 12.5h4.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/><rect x="11.5" y="5.5" width="3" height="7.5" rx=".75" stroke="currentColor" stroke-width="1.25"/>"#,
};
pub static LAPTOP: Icon = Icon {
    name: "deadbolt-laptop",
    view: 16.0,
    body: r#"<rect x="3" y="3.5" width="10" height="7" rx="1" stroke="currentColor" stroke-width="1.25"/><path d="M1.5 12.75h13" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
pub static PHONE: Icon = Icon {
    name: "deadbolt-phone",
    view: 16.0,
    body: r#"<rect x="4.75" y="1.75" width="6.5" height="12.5" rx="1.5" stroke="currentColor" stroke-width="1.25"/><path d="M7.25 12h1.5" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/>"#,
};
pub static TERMINAL: Icon = Icon {
    name: "deadbolt-terminal",
    view: 16.0,
    body: r#"<rect x="1.75" y="2.75" width="12.5" height="10.5" rx="1.5" stroke="currentColor" stroke-width="1.25"/><path d="M4.5 6.25L6.5 8l-2 1.75M8 10h3" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>"#,
};

pub fn screen(s: &App, k: &Kit, dark: bool) -> Paged {
    let o = &s.onboarding;
    match &o.step {
        Step::Welcome => welcome(s, k),
        Step::Create if o.device_ready => create_ready(s, k),
        Step::Create => page(
            "create",
            Some(bar(k, "Back", &CHEVRON_LEFT, |s| s.onboarding_back())),
            col()
                .key("panel")
                .w(PANEL_W)
                .items_start()
                .child(passphrase_form(s, k, Flow::Create)),
        ),
        Step::Join => join(s, k),
        Step::Passphrase => super::ceremony::passphrase(s, k, dark),
        Step::Working(flow) | Step::Done { flow, .. } => {
            super::ceremony::progress(s, k, dark, *flow)
        }
        Step::Recovery(recovery) => super::recovery::recovery(s, k, recovery),
    }
}

pub(crate) fn muted(k: &Kit, key: &str, s: impl Into<String>) -> El {
    text(s.into())
        .key(key)
        .font(k.ty.text_small)
        .color(k.c.text_muted)
        .wrap()
        .w_full()
}

pub(crate) fn title(k: &Kit, key: &str, s: impl Into<String>) -> El {
    text(s.into())
        .key(key)
        .font(TextStyle::new(17.0, 500.0).lh(22.0))
        .color(k.c.text_strong)
}

/// A step: the panel centred in the page, with an optional button in the
/// title bar. A panel taller than the page scrolls.
pub(crate) fn page(key: &str, bar: Option<El>, panel: El) -> Paged {
    let body = col()
        .key("page-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(col().w_full().grow(1.0).center().py(16.0).child(panel));
    Paged {
        body: col().key(key).w_full().h_full().child(body),
        back: bar,
    }
}

/// A button for the title bar: Back or Cancel.
pub(crate) fn bar(k: &Kit, label: &str, glyph: &'static Icon, press: fn(&mut App)) -> El {
    Button::new(label)
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Large)
        .icon(glyph)
        .on_press(press)
        .build(k)
        .key("back")
}

/// A vault nudge with a primary action and "Not now" (`install`, `shortcut`):
/// a toast's card (`rune_kit::Toast`'s width, surface and entrance from the
/// bottom), for the window's corner (`vault::page::nudges`).
pub(crate) fn offer_card(
    k: &Kit,
    key: &str,
    head: impl Into<String>,
    (body_key, body): (&str, impl Into<String>),
    (action_key, action_label, on_action): (&str, &str, fn(&mut App, &mut Tx)),
    on_dismiss: fn(&mut App),
) -> El {
    let card = col()
        .key(key)
        .role("status")
        .w(TOAST_W)
        .padding(12.0)
        .gap(12.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        // A press on the card stays on it, not on the page under it.
        .on_press(|_: &mut App| {});
    k.elevate(card, &k.elevation.floating)
        .transition(Transition::move_edge(Edge::Bottom))
        .motion(Spring::new(0.28, 0.0))
        .child(
            col()
                .key("text")
                .w_full()
                .gap(2.0)
                .child(
                    text(head.into())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(muted(k, body_key, body)),
        )
        .child(
            row()
                .key("actions")
                .gap(8.0)
                .child(
                    Button::new(action_label)
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(on_action)
                        .build(k)
                        .key(action_key),
                )
                .child(
                    Button::new("Not now")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Regular)
                        .on_press(on_dismiss)
                        .build(k)
                        .key("dismiss"),
                ),
        )
}

// -------------------------------------------------------------------------------------------
// Welcome

fn welcome(s: &App, k: &Kit) -> Paged {
    let o = &s.onboarding;
    let mut panel = col()
        .key("panel")
        .w(PANEL_W)
        .items_start()
        .child(wordmark(k, 40.0));
    if let Some(n) = &o.notice {
        panel = panel.child(note(k, n).mt(16.0));
    }
    if let Some(n) = crate::view::recovery_lost(s, k) {
        panel = panel.child(n.mt(24.0));
    }
    panel = panel.child(
        col()
            .key("choices")
            .w_full()
            .gap(8.0)
            .mt(28.0)
            .child(choice(k, "create", &PLUS, "Create a vault", Flow::Create))
            .child(choice(
                k,
                "join",
                &DEVICES,
                "Join from another device",
                Flow::Join,
            )),
    );
    page("welcome", None, panel)
}

/// The name, set in the theme's sans, tight, for the lock and welcome screens.
pub fn wordmark(k: &Kit, size: f32) -> El {
    text("Deadbolt")
        .key("wordmark")
        .role("heading")
        .label("Deadbolt")
        .font(
            TextStyle::new(size, 600.0)
                .lh((size * 1.15).round())
                .tracking(-size * 0.03),
        )
        .color(k.c.text_strong)
}

fn choice(k: &Kit, key: &str, glyph: &'static Icon, label: &str, flow: Flow) -> El {
    let mut card = row()
        .key(key)
        .role("button")
        .label(label.to_owned())
        .focusable(true)
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut App| s.choose(flow))
        .child(
            row()
                .key("glyph")
                .size(32.0, 32.0)
                .center()
                .radius(k.radius.md)
                .fill(k.c.layer_02)
                .child(icon(glyph, 16.0).color(k.c.icon_base)),
        )
        .child(
            text(label.to_owned())
                .key("words")
                .grow(1.0)
                .shrink()
                .font(k.ty.ui_medium)
                .color(k.c.text_strong),
        )
        .child(icon(&CHEVRON_RIGHT, 16.0).key("go").color(k.c.icon_muted));
    for s in k.shadow_layers(&k.elevation.raised) {
        card = card.box_shadow(s);
    }
    card
}

// -------------------------------------------------------------------------------------------
// The forms

/// A step's title and the one line under it.
pub(crate) fn heading(k: &Kit, words: &str, line: &str) -> El {
    col()
        .key("head")
        .w_full()
        .gap(6.0)
        .child(title(k, &format!("title-{words}"), words).transition(Transition::blur_replace()))
        .child(muted(k, &format!("about-{line}"), line).transition(Transition::blur_replace()))
}

/// A notice as one calm line under what it's about: no box, and colour only
/// in the glyph when it's a caution or worse.
pub(crate) fn note(k: &Kit, n: &Notice) -> El {
    let glyph = match n.severity {
        Severity::Neutral => k.c.icon_muted,
        Severity::Caution => k.c.warning.fg,
        Severity::Danger => k.c.danger.fg,
    };
    let words = if n.body.is_empty() {
        n.title.clone()
    } else {
        format!("{} {}", n.title, n.body)
    };
    row()
        .key(format!("note-{words}"))
        .role("status")
        .w_full()
        .gap(8.0)
        .items_start()
        .transition(Transition::opacity())
        .child(icon(&INFO, 14.0).color(glyph).mt(2.0))
        .child(
            text(words)
                .key("words")
                .font(k.ty.text_small)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .shrink(),
        )
}

/// The create step on a device that's set up already: nothing to ask, so
/// it shows only after a failed create, to try again.
fn create_ready(s: &App, k: &Kit) -> Paged {
    let o = &s.onboarding;
    let mut panel = col()
        .key("panel")
        .w(PANEL_W)
        .gap(16.0)
        .items_start()
        .child(title(k, "title", "Create a vault"));
    if let Some(n) = &o.notice {
        panel = panel.child(note(k, n));
    }
    panel = panel.child(
        Button::new("Create vault")
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Large)
            .on_press(|s: &mut App| s.submit_create())
            .build(k)
            .key("submit"),
    );
    page(
        "create",
        Some(bar(k, "Back", &CHEVRON_LEFT, |s| s.onboarding_back())),
        panel,
    )
}

/// The passphrase this device is protected by, chosen twice: the create
/// form, and a join's step once its vault has arrived.
pub(crate) fn passphrase_form(s: &App, k: &Kit, flow: Flow) -> El {
    let o = &s.onboarding;
    let submit = match flow {
        Flow::Create => "Create vault",
        Flow::Join => "Open vault",
    };
    let mut form = col()
        .key("form")
        .w_full()
        .gap(16.0)
        .items_start()
        .child(heading(
            k,
            "Create a passphrase",
            "It unlocks Deadbolt on this device. There’s no reset.",
        ));
    if let Some(n) = &o.notice {
        form = form.child(note(k, n));
    }
    form.child(passphrase_field(s, k))
        .child(repeat_field(s, k))
        .child(
            Button::new(submit)
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Large)
                .disabled(!o.passphrase_ready())
                .on_press(|s: &mut App| s.submit_passphrase())
                .build(k)
                .key("submit"),
        )
}

/// A labelled field with an optional line under it.
fn labelled(k: &Kit, key: &str, label: &str, input: El, under: Option<El>) -> El {
    let mut field = col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(
            text(label.to_owned())
                .key("label")
                .font(k.ty.text_small_medium)
                .color(k.c.text_muted),
        )
        .child(input);
    if let Some(under) = under {
        field = field.child(under);
    }
    field
}

/// A large onboarding field; the caller says what an edit and ⏎ do.
fn text_field(edit: &TextEdit, placeholder: &str) -> TextInput {
    TextInput::new(edit)
        .placeholder(placeholder)
        .large()
        .width(None)
        .on_key(super::key)
}

/// The code's words, as large as the field and monospaced, as the other
/// device shows them.
const CODE: TextStyle = TextStyle::new(17.0, 450.0).mono().lh(24.0);

/// The join's first step: the other device's code, and where to get one.
fn join(s: &App, k: &Kit) -> Paged {
    let o = &s.onboarding;
    let go = Button::new("Join")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Regular)
        .disabled(!o.code_ready())
        .on_press(|s: &mut App| s.submit_join())
        .build(k)
        .key("submit");
    let input = text_field(&o.code, "violin garden tiger lamp")
        .text_style(CODE)
        .height(52.0)
        .spellcheck(false)
        .trailing(go)
        .on_edit(|s: &mut App| &mut s.onboarding.code)
        .on_input_paste(|s: &mut App, pasted, _| s.paste_code(pasted.text()))
        .on_submit(|s: &mut App, _| s.submit_join())
        .build(k)
        .key("code-input");
    let note = o.notice.as_ref().map(|n| note(k, n));
    let panel = col()
        .key("panel")
        .w(PANEL_W)
        .gap(16.0)
        .items_start()
        .child(heading(
            k,
            "Join from another device",
            "Enter the code shown on a device with your vault.",
        ))
        .child(labelled(k, "code", "Code", input, note))
        .child(sources(s, k).mt(8.0));
    page(
        "join",
        Some(bar(k, "Back", &CHEVRON_LEFT, |s| s.onboarding_back())),
        panel,
    )
}

/// "Get a code from", tabs for each way, and what to do there. The steps
/// keep one height, so switching tabs moves nothing.
fn sources(s: &App, k: &Kit) -> El {
    let at = s.onboarding.source;
    let selected = Source::ALL.iter().position(|w| *w == at);
    let soon = row()
        .key("soon")
        .px(5.0)
        .h(16.0)
        .center()
        .radius(4.0)
        .fill(k.c.layer_03)
        .child(text("Soon").font(k.ty.text_xsmall).color(k.c.text_muted));
    let tabs = SegmentedControl::new(&["App", "Mobile", "CLI"], selected)
        .icons(&[Some(&LAPTOP), Some(&PHONE), Some(&TERMINAL)])
        .trailing(1, soon)
        .width(None)
        .as_tabs()
        .on_pick(|s: &mut App, i, _| {
            if let Some(source) = Source::ALL.get(i) {
                s.onboarding.source = *source;
            }
        })
        .build(k)
        .key("sources")
        .label("Get a code from");
    let steps: [El; 2] = match at {
        Source::App => [
            say(k, "Open Deadbolt on a device with your vault"),
            path(k, &["Devices", "Add device"]),
        ],
        Source::Mobile => [
            say(k, "Open Deadbolt on your phone"),
            path(k, &["Devices", "Add device"]),
        ],
        Source::Cli => [
            say(k, "Open a terminal on a machine with your vault"),
            row()
                .key("run")
                .gap(8.0)
                .center_y()
                .child(say(k, "Run"))
                .child(command_chip(k, "deadbolt devices add")),
        ],
    };
    let list = col()
        .key(format!("steps-{at:?}"))
        .w_full()
        .h(76.0)
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .box_shadow(rune::Shadow {
            spread: 0.5,
            color: k.c.border_base,
            ..rune::Shadow::default()
        })
        .children(steps.into_iter().enumerate().map(|(i, step)| {
            row()
                .key(format!("step-{i}"))
                .w_full()
                .h(22.0)
                .gap(10.0)
                .center_y()
                .child(
                    row()
                        .key("n")
                        .size(16.0, 16.0)
                        .center()
                        .radius(8.0)
                        .fill(k.c.layer_03)
                        .child(
                            text(format!("{}", i + 1))
                                .font(crate::view::tnum(k.ty.text_xsmall))
                                .color(k.c.text_muted),
                        ),
                )
                .child(step)
        }));
    col()
        .key("get")
        .w_full()
        .gap(8.0)
        .child(
            text("Get a code from")
                .key("get-label")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        )
        .child(tabs)
        .child(list)
}

fn say(k: &Kit, words: &str) -> El {
    text(words.to_owned())
        .key("say")
        .font(k.ty.text_small)
        .color(k.c.text_base)
}

/// Where to click: "Devices › Add device".
fn path(k: &Kit, parts: &[&str]) -> El {
    let mut out = row().key("path").gap(6.0).center_y();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out = out.child(icon(&CHEVRON_RIGHT, 12.0).color(k.c.icon_muted));
        }
        out = out.child(
            text((*part).to_owned())
                .font(k.ty.text_small_medium)
                .color(k.c.text_strong),
        );
    }
    out
}

/// A command to run, copied by a press.
fn command_chip(k: &Kit, command: &'static str) -> El {
    row()
        .key("command")
        .role("button")
        .label(format!("Copy {command}"))
        .focusable(true)
        .h(22.0)
        .px(7.0)
        .gap(6.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .hover(k.c.hover)
        .press(k.c.pressed)
        .cursor(Cursor::Pointer)
        .on_press_tx(move |_: &mut App, tx: &mut Tx| tx.copy(command))
        .child(
            text(command)
                .font(TextStyle::new(12.0, 450.0).mono().lh(16.0))
                .color(k.c.text_strong),
        )
        .child(icon(k.glyph.copy, 12.0).color(k.c.icon_muted))
}

fn passphrase_field(s: &App, k: &Kit) -> El {
    let o = &s.onboarding;
    let input = text_field(&o.passphrase, "Passphrase")
        .revealed(o.passphrase_shown)
        .trailing(reveal(k, o.passphrase_shown, |s| {
            &mut s.onboarding.passphrase_shown
        }))
        .on_edit(|s: &mut App| &mut s.onboarding.passphrase)
        .on_submit(|s: &mut App, _| s.advance_passphrase())
        .build(k)
        .key("passphrase-input");
    labelled(
        k,
        "passphrase",
        "Passphrase",
        input,
        Some(strength_meter(k, &o.passphrase, o.strength())),
    )
}

/// The eye at a passphrase field's end: a press, click or key, shows the
/// passphrase or hides it again, as in the item editor.
fn reveal(k: &Kit, shown: bool, flag: fn(&mut App) -> &mut bool) -> El {
    reveal_button(k, "passphrase", shown)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut App| {
            let shown = flag(s);
            *shown = !*shown;
        })
        .build(k)
        .key("reveal")
}

/// Three bars and a word. The line is always there, so typing never moves
/// the field below it.
fn strength_meter(k: &Kit, passphrase: &TextEdit, strength: Strength) -> El {
    let (filled, words) = match strength {
        Strength::TooShort if passphrase.text.is_empty() => (0, ""),
        Strength::TooShort => (0, "Too short"),
        Strength::Weak => (1, "Weak"),
        Strength::Fair => (2, "Fair"),
        Strength::Strong => (3, "Strong"),
    };
    let ink = if strength == Strength::Weak {
        k.c.danger.fg
    } else {
        k.c.text_strong
    };
    let meter = row()
        .key("meter")
        .w(72.0)
        .h(3.0)
        .gap(4.0)
        .children((0..3).map(|i| {
            el().key(format!("seg{i}"))
                .grow(1.0)
                .h(3.0)
                .radius(1.5)
                .fill(if i < filled { ink } else { k.c.layer_03 })
        }));
    row()
        .key("strength")
        .w_full()
        .h(16.0)
        .gap(10.0)
        .center_y()
        .child(meter)
        .child(
            text(words)
                .key("words")
                .font(k.ty.text_small)
                .color(k.c.text_muted),
        )
}

fn repeat_field(s: &App, k: &Kit) -> El {
    let o = &s.onboarding;
    let mismatch = o.repeat_matches() == Some(false);
    let input = text_field(&o.repeat, "Repeat passphrase")
        .revealed(o.repeat_shown)
        .trailing(reveal(k, o.repeat_shown, |s| {
            &mut s.onboarding.repeat_shown
        }))
        .on_edit(|s: &mut App| &mut s.onboarding.repeat)
        .on_submit(|s: &mut App, _| s.submit_passphrase())
        .build(k)
        .key("repeat-input");
    let line = mismatch.then(|| {
        note(
            k,
            &Notice::new(Severity::Neutral, "Doesn’t match the passphrase.", ""),
        )
    });
    labelled(k, "repeat", "Repeat passphrase", input, line)
}
// -------------------------------------------------------------------------------------------
// The empty vault

/// What to do with a vault that has nothing in it yet: import an export.
pub fn empty_vault(s: &App, k: &Kit) -> El {
    let vault = s
        .status
        .as_ref()
        .and_then(|st| st.vaults.iter().find(|v| v.default).or(st.vaults.first()))
        .map_or("Your vault".to_owned(), |v| v.name.clone());
    col()
        .key("guide")
        .w_full()
        .gap(20.0)
        .transition(Transition::opacity())
        .child(
            text(format!("{vault} is empty"))
                .key("title")
                .font(TextStyle::new(20.0, 500.0).lh(26.0))
                .color(k.c.text_strong),
        )
        .child(crate::import::view::drop_zone(s, k))
        .children(crate::import::view::error(s, k))
}
