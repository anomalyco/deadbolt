//! Running first-run ceremonies: honest stage progress, the deadbolt throw
//! moment when a vault is ready.

use rune::{Color, Curve, Cycle, Easing, El, Shadow, Spring, Transition, col, el, icon, row, text};
use rune_kit::Kit;

use super::view::{PANEL_W, bar, muted, page, passphrase_form, title};
use super::worker::Stage;
use super::{Flow, Step};
use crate::model::App;
use crate::view::Paged;

/// The bolt's throw: the one sanctioned flourish (the "playful" spring, .3 / .3).
const THROW: Spring = Spring::new(0.3, 0.3);

/// A slow breath for "working on it". Reduced motion holds it full.
const BREATHE: Cycle = Cycle {
    period: 1.4,
    phase: 0.0,
    stops: &[(0.0, 1.0), (0.5, 0.3), (1.0, 1.0)],
    still: 1.0,
    fps: 30.0,
};

pub(super) fn progress(s: &App, k: &Kit, dark: bool, flow: Flow) -> Paged {
    let o = &s.onboarding;
    let done = matches!(o.step, Step::Done { .. });
    let (heading, about) = match (&o.step, flow) {
        (Step::Done { vault, from, .. }, Flow::Join) => (
            format!("Joined {vault}"),
            from.as_ref().map(|from| format!("Synced from {from}.")),
        ),
        (Step::Done { .. }, Flow::Create) => ("Vault created".to_owned(), None),
        (_, Flow::Create) => ("Creating your vault".to_owned(), None),
        // Cancelled: a passphrase already sent finishes setting up first.
        (_, Flow::Join) if o.stopping() => ("Stopping".to_owned(), None),
        (_, Flow::Join) => ("Joining".to_owned(), None),
    };
    let mut head = col().key("head").w_full().gap(6.0).child(
        title(k, &format!("title-{heading}"), heading).transition(Transition::blur_replace()),
    );
    if let Some(about) = about {
        head = head.child(
            muted(k, &format!("about-{about}"), about).transition(Transition::blur_replace()),
        );
    }
    let mut panel = col()
        .key("panel")
        .w(PANEL_W)
        .gap(24.0)
        .items_start()
        .child(bolt(k, dark, done, o.phase))
        .child(head);
    if !done {
        panel = panel.child(steps(s, k, flow));
    }
    let key = match flow {
        Flow::Create => "progress-create",
        Flow::Join => "progress-join",
    };
    let cancel = (flow == Flow::Join && o.can_cancel())
        .then(|| bar(k, "Cancel", k.glyph.close, |s| s.cancel_join()));
    page(key, cancel, panel)
}

/// A join whose vault has arrived and waits for this device's passphrase:
/// the bolt holds its place from the progress before it.
pub(super) fn passphrase(s: &App, k: &Kit, dark: bool) -> Paged {
    let o = &s.onboarding;
    let panel = col()
        .key("panel")
        .w(PANEL_W)
        .gap(24.0)
        .items_start()
        .child(bolt(k, dark, false, o.phase))
        .child(passphrase_form(s, k, Flow::Join));
    page(
        "progress-join",
        Some(bar(k, "Cancel", k.glyph.close, |s| s.cancel_join())),
        panel,
    )
}

/// What the running request has done and is doing. A join shows only the
/// device it found, once it's found, then the passphrase being protected.
fn steps(s: &App, k: &Kit, flow: Flow) -> El {
    let o = &s.onboarding;
    let mut steps = col().key("steps").w_full().gap(10.0);
    let at = o
        .stage
        .and_then(|st| o.plan.iter().position(|p| *p == st))
        .unwrap_or(0);
    for (i, stage) in o.plan.iter().enumerate() {
        let state = if i < at {
            Mark::Done
        } else if i == at {
            Mark::Active
        } else {
            Mark::Pending
        };
        let label = match (flow, stage) {
            (Flow::Join, Stage::Joining) => match &o.pairing {
                Some(p) => format!("Found {}", p.inviter),
                None => continue,
            },
            (_, Stage::Starting) => "Starting Deadbolt".to_owned(),
            (_, Stage::Protecting) => "Protecting your passphrase".to_owned(),
            (_, Stage::CreatingVault) => format!("Creating {}", super::FIRST_VAULT),
            (_, Stage::Joining) => "Getting the vault".to_owned(),
        };
        // A found device is found: no breathing for it.
        let state = if flow == Flow::Join && *stage == Stage::Joining {
            Mark::Found
        } else {
            state
        };
        steps = steps.child(step_row(k, *stage, state, label));
    }
    steps
}

#[derive(Clone, Copy, PartialEq)]
enum Mark {
    Pending,
    Active,
    Done,
    /// The other device, found: a still dot.
    Found,
}

fn step_row(k: &Kit, stage: Stage, mark: Mark, label: String) -> El {
    let glyph = match mark {
        Mark::Done => row()
            .key("done")
            .size(16.0, 16.0)
            .center()
            .transition(Transition::blur_replace())
            .child(icon(k.glyph.check_small, 16.0).color(k.c.icon_base)),
        Mark::Active => row()
            .key("active")
            .size(16.0, 16.0)
            .center()
            .transition(Transition::blur_replace())
            .child(
                el().key("dot")
                    .size(6.0, 6.0)
                    .radius(3.0)
                    .fill(k.c.text_strong)
                    .cycle(BREATHE),
            ),
        Mark::Found => row()
            .key("found")
            .size(16.0, 16.0)
            .center()
            .transition(Transition::blur_replace())
            .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.text_strong)),
        Mark::Pending => row()
            .key("pending")
            .size(16.0, 16.0)
            .center()
            .transition(Transition::blur_replace())
            .child(el().size(4.0, 4.0).radius(2.0).fill(k.c.text_faint)),
    };
    let ink = match mark {
        Mark::Done => k.c.text_muted,
        Mark::Active | Mark::Found => k.c.text_strong,
        Mark::Pending => k.c.text_faint,
    };
    let words = text(label)
        .key(format!("label-{stage:?}"))
        .font(k.ty.text_small)
        .color(ink)
        .transition(Transition::blur_replace());
    row()
        .key(format!("stage-{stage:?}"))
        .w_full()
        .gap(10.0)
        .items_start()
        .child(glyph.mt(1.0))
        .child(words)
}

/// Geometry of the bolt mark, in points.
mod geo {
    pub const W: f32 = 80.0;
    pub const H: f32 = 52.0;
    pub const BODY: f32 = 52.0;
    pub const BOLT: [f32; 2] = [30.0, 10.0];
    /// The bolt's left edge: drawn back flush inside the body, and thrown
    /// across the gap with its tip in the strike.
    pub const BACK: f32 = 22.0;
    pub const THROWN: f32 = 46.0;
    /// The strike plate the bolt enters.
    pub const STRIKE: [f32; 4] = [70.0, 11.0, 8.0, 30.0];
}

/// The deadbolt: a body and, across a gap, the strike. While work runs the
/// bolt is drawn back inside the body. When the vault is ready it throws
/// across the gap into the strike, which flashes hot on contact and cools
/// through red to rest.
fn bolt(k: &Kit, dark: bool, done: bool, phase: usize) -> El {
    // The theme's ember: red, and its pale end for the flash.
    let accent = rune_theme_opencode::brand(dark);
    let rest = k.c.layer_03;
    let hot = rune_theme_opencode::ember(dark, if dark { 12 } else { 7 });
    // (strike fill, its colour spring, glow opacity, glow curve) per phase.
    let (strike, spring, glow, curve): (Color, Spring, f32, Curve) = match (done, phase) {
        (false, _) | (true, 0) => (rest, Spring::new(0.3, 0.0), 0.0, Curve::linear(0.1)),
        // Contact: instant attack.
        (true, 1) => (hot, Spring::new(0.06, 0.0), 1.0, Curve::linear(0.05)),
        // Cooling: hot to red quickly; the glow decays fast, then slowly.
        (true, 2) => (
            accent,
            Spring::new(0.3, 0.0),
            0.0,
            Curve::tween(1.1, Easing::cubic(0.0, 0.0, 0.2, 1.0)),
        ),
        // Red to rest.
        (true, _) => (
            rest,
            Spring::new(0.9, 0.0),
            0.0,
            Curve::tween(1.1, Easing::cubic(0.0, 0.0, 0.2, 1.0)),
        ),
    };
    let [sx, sy, sw, sh] = geo::STRIKE;
    let x = if done { geo::THROWN } else { geo::BACK };
    let ring = Shadow {
        spread: 0.5,
        color: k.c.border_base,
        ..Shadow::default()
    };
    el().key("bolt")
        .role("img")
        .label(if done { "Locked" } else { "Unlocked" })
        .size(geo::W, geo::H)
        // Light from the strike, local to it.
        .child(
            el().key("glow")
                .absolute(sx, sy)
                .size(sw, sh)
                .radius(3.0)
                .fill(k.alpha(accent, 0.6))
                .box_shadow(Shadow {
                    blur: 18.0,
                    spread: 3.0,
                    color: k.alpha(accent, 0.8),
                    ..Shadow::default()
                })
                .opacity(glow)
                .opacity_motion(curve),
        )
        // Behind the body, so it slides out of it.
        .child(
            el().key("throw")
                .absolute(x, (geo::H - geo::BOLT[1]) / 2.0)
                .size(geo::BOLT[0], geo::BOLT[1])
                .radius(2.0)
                .fill(k.c.text_strong)
                .motion(THROW),
        )
        .child(
            el().key("body")
                .absolute(0.0, 0.0)
                .size(geo::BODY, geo::BODY)
                .radius(k.radius.lg + 4.0)
                .fill(k.c.layer_02)
                .box_shadow(ring)
                .child(
                    el().key("keyhole")
                        .absolute(22.0, 16.0)
                        .size(8.0, 8.0)
                        .radius(4.0)
                        .fill(k.c.bg_base),
                )
                .child(
                    el().key("slot")
                        .absolute(24.5, 21.0)
                        .size(3.0, 11.0)
                        .radius(1.5)
                        .fill(k.c.bg_base),
                ),
        )
        .child(
            el().key("strike")
                .absolute(sx, sy)
                .size(sw, sh)
                .radius(2.0)
                .fill(strike)
                .box_shadow(ring)
                .motion(spring),
        )
}
