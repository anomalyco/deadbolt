//! Devices' sheets: Add device's code, QR code and countdown, then who
//! joined; Join a vault's code; New vault's name; and "Joined" on the device
//! that just joined; and the confirm before removing a device.

use rune::{Color, Cycle, El, Key, Shape, TextStyle, canvas, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

use super::{CODE_SECS, Mode, code_ready, device_glyph, device_label, gray, green, srgb};
use crate::model::App;
use crate::view::theme::{CHECK, DEVICES};

/// The sheet over the window, if one is open, on its scrim.
pub(crate) fn sheet(s: &App, k: &Kit) -> Option<El> {
    let d = &s.devices;
    let card = match d.mode {
        Mode::List => return None,
        Mode::Add if d.joined.is_some() => joined_sheet(s, k),
        Mode::Add => add_sheet(s, k),
        Mode::Join if d.noted.is_some() => noted_sheet(k),
        Mode::Join | Mode::Create => field_sheet(s, k, d.mode),
        Mode::Remove => remove_sheet(s, k),
    };
    Some(scrim(k, "devices-over", card).on_press_tx(|s: &mut App, tx| s.close_devices_sheet(tx)))
}

/// `card` over the window on its scrim; a press on the scrim is the
/// caller's to handle.
pub(crate) fn scrim(k: &Kit, key: &str, card: El) -> El {
    col()
        .key(key.to_owned())
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .center()
        .fill(k.dark_a(0.52))
        .transition(crate::view::instant())
        .child(card.on_press(|_: &mut App| {}))
}

/// The sheet's surface: 276 or 340 wide, its own padding.
pub(crate) fn surface(k: &Kit, key: &str, width: f32) -> El {
    col()
        .key(key.to_owned())
        .role("dialog")
        .w(width)
        .radius(18.0)
        .continuous_corners()
        .fill(if k.dark { gray(0x1e) } else { k.c.bg_base })
        .border(
            1.0,
            if k.dark {
                k.light(0.09)
            } else {
                k.dark_a(0.08)
            },
        )
        .box_shadow(rune::Shadow {
            y: 26.0,
            blur: 64.0,
            color: k.dark_a(0.65),
            ..rune::Shadow::default()
        })
}

/// The Add device sheet's header: the Devices glyph and its name.
fn sheet_head(k: &Kit) -> El {
    row()
        .key("sheet-head")
        .h(18.0)
        .gap(6.0)
        .center_y()
        .child(icon(&DEVICES, 14.0).color(k.c.icon_faint))
        .child(
            text("Add device")
                .font(TextStyle::new(12.5, 500.0).lh(18.0))
                .color(k.c.text_muted),
        )
}

/// The countdown's 228-point rounded square, its corner 26.
const RING: f32 = 228.0;
const RING_R: f32 = 26.0;

/// The code, its QR code inside the draining ring, and Cancel.
fn add_sheet(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let ink = if k.dark { gray(0xec) } else { gray(0x17) };
    let left = d.code.as_ref().map_or(1.0, |(_, expires)| {
        let now = crate::activity::now() as f64;
        ((*expires as f64 - now) / CODE_SECS).clamp(0.0, 1.0) as f32
    });
    let qr = d.qr.as_ref().map(|qr| {
        crate::view::qr::view(qr, crate::view::qr::cell(qr, 185.0, 5.0), ink)
            .transition(rune::Transition::opacity())
    });
    let words = d.code.as_ref().map(|(code, _)| {
        row()
            .key(format!("words-{}", code.len()))
            .h(18.0)
            .mt(16.0)
            .gap(14.0)
            .transition(rune::Transition::opacity())
            .children(code.split('-').map(|word| {
                text(word.to_owned())
                    .font(TextStyle::new(13.5, 500.0).lh(18.0).mono())
                    .color(k.c.text_strong)
            }))
    });
    let card = surface(k, "add-sheet", 276.0)
        .label("Add device")
        .pt(18.0)
        .px(24.0)
        .pb(24.0)
        .items_center()
        .child(sheet_head(k))
        .child(
            el().key("qbox")
                .size(RING, RING)
                .mt(14.0)
                .center()
                .child(ring(k, left))
                .children(qr),
        )
        .children(words)
        .children(d.problem.clone().map(|p| {
            text(p)
                .key("problem")
                .font(k.ty.text_small)
                .color(k.c.danger.fg)
                .wrap()
                .w_full()
                .mt(12.0)
        }));
    card.child(
        row()
            .key("cancel")
            .role("button")
            .label("Cancel")
            .w(RING)
            .h(30.0)
            .mt(18.0)
            .radius(8.0)
            .continuous_corners()
            .fill(if k.dark { gray(0x31) } else { k.c.layer_02 })
            .border(
                1.0,
                if k.dark {
                    k.light(0.07)
                } else {
                    k.dark_a(0.07)
                },
            )
            .hover(if k.dark { gray(0x38) } else { k.c.hover })
            .center()
            .on_press_tx(|s: &mut App, tx| s.close_devices_sheet(tx))
            .child(
                text("Cancel")
                    .font(TextStyle::new(13.0, 500.0).lh(16.0))
                    .color(k.c.text_strong),
            ),
    )
}

/// A point `t` (0 to 1) of the way round the ring, clockwise from the top's
/// centre.
fn ring_point(t: f32) -> [f32; 2] {
    let side = RING - 1.5;
    let (o, r) = (0.75, RING_R);
    let straight = side - 2.0 * r;
    let arc = std::f32::consts::FRAC_PI_2 * r;
    let total = 4.0 * (straight + arc);
    let mut at = t.clamp(0.0, 1.0) * total;
    let c = [o + side / 2.0, o + side / 2.0];
    // From the top's centre: half a straight, then arc and straight in turn.
    let half = straight / 2.0;
    if at <= half {
        return [c[0] + at, o];
    }
    at -= half;
    let corners = [
        ([o + side - r, o + r], -90.0_f32),
        ([o + side - r, o + side - r], 0.0),
        ([o + r, o + side - r], 90.0),
        ([o + r, o + r], 180.0),
    ];
    let starts = [
        [o + side, o + r],
        [o + side - r, o + side],
        [o, o + side - r],
        [o + r, o],
    ];
    let dirs = [[0.0, 1.0], [-1.0, 0.0], [0.0, -1.0], [1.0, 0.0]];
    for i in 0..4 {
        if at <= arc {
            let (centre, from) = corners[i];
            let angle = (from + at / arc * 90.0).to_radians();
            return [centre[0] + r * angle.cos(), centre[1] + r * angle.sin()];
        }
        at -= arc;
        let length = if i == 3 { half } else { straight };
        if at <= length {
            return [
                starts[i][0] + dirs[i][0] * at,
                starts[i][1] + dirs[i][1] * at,
            ];
        }
        at -= length;
    }
    c
}

/// The countdown: a faint track, what's left of the code's life lit from the
/// head to the top's centre, and the head with its slow halo.
fn ring(k: &Kit, left: f32) -> El {
    let path = outline();
    let track = if k.dark {
        k.light(0.08)
    } else {
        k.dark_a(0.08)
    };
    let lit = gray(0x9a);
    let full = Shape::new().stroke_path(&path, 1.5, rune::LineCap::Round, lit);
    let head = ring_point(1.0 - left);
    let halo = |key: &str, size: f32, opacity: f32| {
        el().key(key.to_owned())
            .size(size, size)
            .radius(size / 2.0)
            .fill(Color::WHITE.alpha(opacity))
            .absolute(head[0] - size / 2.0, head[1] - size / 2.0)
    };
    el().key("ring")
        .size(RING, RING)
        .pin(Some(0.0), None, None, Some(0.0))
        .child(
            canvas(Shape::new().stroke_path(&path, 1.5, rune::LineCap::Round, track))
                .key("track")
                .size(RING, RING)
                .absolute(0.0, 0.0),
        )
        .child(
            canvas(full.trimmed(1.0 - left, 1.0))
                .key("left")
                .size(RING, RING)
                .absolute(0.0, 0.0),
        )
        .child(halo("pulse", 17.0, 0.12).cycle(Cycle {
            period: 2.0,
            phase: 0.0,
            stops: &[(0.0, 1.0), (1.0, 0.0)],
            still: 0.0,
            fps: 30.0,
        }))
        .child(halo("halo", 11.0, 0.1))
        .child(halo("head", 5.0, 1.0))
}

/// The ring's outline starting at the top's centre, clockwise.
fn outline() -> rune::Path {
    let (o, side, r) = (0.75, RING - 1.5, RING_R);
    let (x2, y2, mid) = (o + side, o + side, o + side / 2.0);
    rune::Path::from_svg(&format!(
        "M{mid} {o} H{} A{r} {r} 0 0 1 {x2} {} V{} A{r} {r} 0 0 1 {} {y2} H{} A{r} {r} 0 0 1 {o} {} V{} A{r} {r} 0 0 1 {} {o} H{mid}",
        x2 - r,
        o + r,
        y2 - r,
        x2 - r,
        o + r,
        y2 - r,
        o + r,
        o + r,
    ))
}

/// "<name> joined": the device's tile among three hairline squares, and a
/// quiet Remove where Cancel was.
fn joined_sheet(s: &App, k: &Kit) -> El {
    let Some((device, _)) = &s.devices.joined else {
        return el();
    };
    let surface_ink = if k.dark { gray(0x1e) } else { k.c.bg_base };
    let square = |key: &str, size: f32, radius: f32, opacity: f32| {
        el().key(key.to_owned())
            .size(size, size)
            .radius(radius)
            .border(
                1.5,
                if k.dark {
                    k.light(opacity)
                } else {
                    k.dark_a(opacity)
                },
            )
            .absolute((RING - size) / 2.0, (RING - size) / 2.0)
    };
    let badge = el()
        .key("badge")
        .size(24.0, 24.0)
        .radius(12.0)
        .fill(green())
        .border(3.0, surface_ink)
        .center()
        .pin(None, Some(-7.0), Some(-7.0), None)
        .child(icon(&CHECK, 12.0).color(srgb("#06220f")));
    let big = el()
        .key("device-tile")
        .size(72.0, 72.0)
        .radius(18.0)
        .continuous_corners()
        .fill(if k.dark {
            k.light(0.07)
        } else {
            k.dark_a(0.05)
        })
        .center()
        .child(icon(device_glyph(device), 36.0).color(k.c.icon_base))
        .child(badge);
    surface(k, "joined-sheet", 276.0)
        .label(format!("{} joined", device_label(device)))
        .pt(18.0)
        .px(24.0)
        .pb(24.0)
        .items_center()
        .child(sheet_head(k))
        .child(
            el().key("qbox")
                .size(RING, RING)
                .mt(14.0)
                .center()
                .child(square("rip1", 112.0, 38.0, 0.10))
                .child(square("rip2", 156.0, 60.0, 0.06))
                .child(square("rip3", 204.0, 84.0, 0.03))
                .child(big),
        )
        .child(
            row()
                .key("joined-words")
                .h(18.0)
                .mt(16.0)
                .gap(5.0)
                .child(
                    text(device_label(device))
                        .font(TextStyle::new(14.0, 600.0).lh(18.0))
                        .color(k.c.text_strong),
                )
                .child(
                    text("joined")
                        .font(TextStyle::new(14.0, 400.0).lh(18.0))
                        .color(k.c.text_muted),
                ),
        )
        .child(
            row()
                .key("remove")
                .role("button")
                .label("Remove")
                .h(30.0)
                .mt(18.0)
                .px(10.0)
                .center()
                .on_press_tx(|s: &mut App, tx| s.remove_joined(tx))
                .child(
                    text("Remove")
                        .font(TextStyle::new(12.5, 400.0).lh(16.0))
                        .color(k.c.text_faint),
                ),
        )
}

/// Join's code, or Create's name, with Cancel and the sheet's own button.
fn field_sheet(s: &App, k: &Kit, mode: Mode) -> El {
    let d = &s.devices;
    let (title, placeholder, label, ready) = match mode {
        Mode::Join => ("Join a vault", "Code", "Join", code_ready(&d.field.text)),
        _ => (
            "New vault",
            "Name",
            "Create",
            !d.field.text.trim().is_empty(),
        ),
    };
    let mut input = TextInput::new(&d.field)
        .placeholder(placeholder)
        .width(None)
        .height(36.0)
        .disabled(d.busy)
        .on_edit(|s: &mut App| &mut s.devices.field)
        .on_key(|s: &mut App, ev, tx| {
            ev.key == Key::Escape && s.devices_sheet_key(ev, tx).unwrap_or(false)
        });
    if mode == Mode::Join {
        input = input.on_submit(|s: &mut App, _| s.join_vault());
    } else {
        input = input.on_submit(|s: &mut App, _| s.create_vault());
    }
    let submit = Button::new(if d.busy { "…" } else { label })
        .variant(ButtonVariant::Contrast)
        .control_size(ControlSize::Small)
        .disabled(d.busy || !ready)
        .on_press(move |s: &mut App| {
            if mode == Mode::Join {
                s.join_vault();
            } else {
                s.create_vault();
            }
        })
        .build(k)
        .key("submit")
        .focusable(false);
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .on_press_tx(|s: &mut App, tx| s.close_devices_sheet(tx))
        .build(k)
        .key("cancel")
        .focusable(false);
    surface(
        k,
        if mode == Mode::Join {
            "join-sheet"
        } else {
            "create-sheet"
        },
        340.0,
    )
    .label(title)
    .radius(14.0)
    .padding(16.0)
    .child(
        text(title)
            .key("title")
            .font(TextStyle::new(14.0, 600.0).lh(18.0))
            .color(k.c.text_strong)
            .px(4.0)
            .pb(12.0),
    )
    .children((mode == Mode::Create).then(|| {
        text("Name")
            .key("label")
            .font(TextStyle::new(11.5, 500.0).lh(14.0))
            .color(k.c.text_faint)
            .px(4.0)
            .pb(7.0)
    }))
    .child(input.build(k).key("sheet-field").label(placeholder))
    .children(d.problem.clone().map(|p| {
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
            (submit, cancel)
        } else {
            (cancel, submit)
        };
        row()
            .key("foot")
            .w_full()
            .mt(16.0)
            .gap(8.0)
            .child(el().grow(1.0))
            .child(first)
            .child(second)
    })
}

/// "Remove <name>?": what removing can't undo, Cancel, and Remove.
fn remove_sheet(s: &App, k: &Kit) -> El {
    let d = &s.devices;
    let name = d.removing.as_ref().map(device_label).unwrap_or_default();
    let title = format!("Remove {name}?");
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .disabled(d.busy)
        .on_press_tx(|s: &mut App, tx| s.close_devices_sheet(tx))
        .build(k)
        .key("cancel")
        .focusable(false);
    let remove = Button::new(if d.busy { "Removing…" } else { "Remove" })
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(d.busy)
        .on_press(|s: &mut App| s.remove_device())
        .build(k)
        .key("remove-now")
        .focusable(false);
    surface(k, "remove-sheet", 340.0)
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
            text("Change passwords it could see.")
                .key("body")
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .px(4.0)
                .pt(6.0),
        )
        .children(d.problem.clone().map(|p| {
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
                (remove, cancel)
            } else {
                (cancel, remove)
            };
            row()
                .key("foot")
                .w_full()
                .mt(16.0)
                .gap(8.0)
                .child(el().grow(1.0))
                .child(first)
                .child(second)
        })
}

/// "Joined", on the device that just joined, before it closes itself.
fn noted_sheet(k: &Kit) -> El {
    surface(k, "noted-sheet", 340.0)
        .radius(14.0)
        .pt(30.0)
        .px(20.0)
        .pb(26.0)
        .items_center()
        .child(
            el().key("ok")
                .size(46.0, 46.0)
                .radius(23.0)
                .fill(k.c.success.icon.alpha(0.13))
                .border(1.0, k.c.success.icon.alpha(0.22))
                .center()
                .child(icon(&CHECK, 22.0).color(k.c.success.icon)),
        )
        .child(
            text("Joined")
                .key("title")
                .font(TextStyle::new(14.0, 600.0).lh(18.0))
                .color(k.c.text_strong)
                .mt(15.0),
        )
}

#[cfg(test)]
mod tests {
    use super::{RING, ring_point};

    #[test]
    fn the_ring_starts_at_the_tops_centre_and_goes_round_clockwise() {
        let top = ring_point(0.0);
        assert!((top[0] - RING / 2.0).abs() < 0.01 && (top[1] - 0.75).abs() < 0.01);
        let quarter = ring_point(0.25);
        assert!(quarter[0] > RING - 2.0, "{quarter:?}");
        let end = ring_point(1.0);
        assert!((end[0] - RING / 2.0).abs() < 0.5, "{end:?}");
    }
}
